/*
 * Copyright contributors to the IBM Verify SDK for Android project
 */
package com.ibm.security.verifysdk.mfa.demoapp

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.google.zxing.integration.android.IntentIntegrator
import com.google.zxing.integration.android.IntentResult
import com.ibm.security.verifysdk.core.ErrorMessage
import com.ibm.security.verifysdk.core.helper.ContextHelper
import com.google.firebase.messaging.FirebaseMessaging
import com.ibm.security.verifysdk.mfa.EnrollableType
import com.ibm.security.verifysdk.mfa.FactorType
import com.ibm.security.verifysdk.mfa.MFAAuthenticatorDescriptor
import com.ibm.security.verifysdk.mfa.MFARegistrationController
import com.ibm.security.verifysdk.mfa.MFAServiceController
import com.ibm.security.verifysdk.mfa.MFAServiceDescriptor
import com.ibm.security.verifysdk.mfa.PendingTransactionInfo
import com.ibm.security.verifysdk.mfa.UserAction
import com.ibm.security.verifysdk.mfa.completeTransaction
import com.ibm.security.verifysdk.mfa.getCryptoObjectForTransaction
import com.ibm.security.verifysdk.mfa.demoapp.Constants.KEY_AUTHENTICATOR
import com.ibm.security.verifysdk.mfa.demoapp.Constants.KEY_AUTHENTICATOR_TYPE
import com.ibm.security.verifysdk.mfa.demoapp.Constants.PREFS_NAME
import com.ibm.security.verifysdk.mfa.demoapp.Constants.TYPE_CLOUD
import com.ibm.security.verifysdk.mfa.demoapp.Constants.TYPE_ONPREM
import com.ibm.security.verifysdk.mfa.demoapp.ui.theme.MFADemoTheme
import com.ibm.security.verifysdk.mfa.model.cloud.CloudAuthenticator
import com.ibm.security.verifysdk.mfa.model.onprem.OnPremiseAuthenticator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.InternalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.modules.SerializersModule
import kotlinx.serialization.modules.polymorphic
import kotlinx.serialization.modules.subclass
import org.slf4j.Logger
import org.slf4j.LoggerFactory
import java.util.concurrent.Executor

/**
 * UI state data class for better state management
 */
data class MFADemoUiState(
    val authenticatorName: String = "",
    val serviceName: String = "",
    val transactionMessage: String = "",
    val transactionFactorType: String = "",
    val hasAuthenticator: Boolean = false,
    val hasTransaction: Boolean = false,
    val isLoading: Boolean = false,
    val errorMessage: String? = null,
    val successMessage: String? = null,
    val showDeleteConfirmation: Boolean = false
)

@OptIn(InternalSerializationApi::class, ExperimentalSerializationApi::class)
class MainActivity : FragmentActivity() {

    private val log: Logger = LoggerFactory.getLogger(javaClass.name)
    private var mfaAuthenticatorDescriptor: MFAAuthenticatorDescriptor? = null
    private var mfaService: MFAServiceDescriptor? = null
    private var currentPendingTransaction: PendingTransactionInfo? = null
    private lateinit var biometricPrompt: BiometricPrompt
    private lateinit var promptInfo: BiometricPrompt.PromptInfo

    private var uiState by mutableStateOf(MFADemoUiState())

    @OptIn(InternalSerializationApi::class)
    private val json = Json {
        ignoreUnknownKeys = true
        prettyPrint = true
        serializersModule = SerializersModule {
            polymorphic(FactorType::class) {
                subclass(FactorType.Totp::class)
                subclass(FactorType.Hotp::class)
                subclass(FactorType.Biometric::class)
                subclass(FactorType.UserPresence::class)
            }
        }
    }


    private val requestPermissionLauncher =
        registerForActivityResult(
            ActivityResultContracts.RequestPermission()
        ) { isGranted: Boolean ->
            if (isGranted) {
                startQRCodeScanning()
            } else {
                log.debug("Permission denied")
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        ContextHelper.init(applicationContext)

        initializeFirebaseMessaging()
        setupBiometricPrompt()

        loadAuthenticator()

        setContent {
            MFADemoTheme {
                MFADemoScreen(
                    uiState = uiState,
                    onScanQRCode = { requestCamera() },
                    onCheckTransactions = { checkPendingTransaction() },
                    onApproveTransaction = { handleApproveTransaction() },
                    onDenyTransaction = { completeTransaction(UserAction.DENY) },
                    onDeleteAuthenticator = { updateUiState { copy(showDeleteConfirmation = true) } },
                    onConfirmDelete = { confirmDeleteAuthenticator() },
                    onDismissDeleteDialog = { updateUiState { copy(showDeleteConfirmation = false) } },
                    onDismissError = { updateUiState { copy(errorMessage = null) } },
                    onDismissSuccess = { updateUiState { copy(successMessage = null) } }
                )
            }
        }

        // Handle intent extras from push notification
        handleIntentExtras(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        // Handle intent extras when activity is already running
        handleIntentExtras(intent)
    }

    /**
     * Handle intent extras passed from push notification.
     * If the intent contains transaction data, automatically check and process the transaction.
     *
     * @param intent The intent containing potential transaction data
     */
    private fun handleIntentExtras(intent: Intent?) {
        intent?.let {
            val shouldHandleTransaction =
                it.getBooleanExtra(Constants.EXTRA_HANDLE_TRANSACTION, false)
            val transactionId = it.getStringExtra(Constants.EXTRA_TRANSACTION_ID)
            val authenticatorId = it.getStringExtra(Constants.EXTRA_AUTHENTICATOR_ID)

            if (shouldHandleTransaction && transactionId != null && authenticatorId != null) {
                log.info("Handling immediate transaction from push notification")
                log.info("Transaction ID: $transactionId")
                log.info("Authenticator ID: $authenticatorId")

                // Clear the intent extras to prevent re-processing
                it.removeExtra(Constants.EXTRA_HANDLE_TRANSACTION)
                it.removeExtra(Constants.EXTRA_TRANSACTION_ID)
                it.removeExtra(Constants.EXTRA_AUTHENTICATOR_ID)

                // Automatically check for pending transactions
                checkPendingTransaction(authenticatorId, transactionId)
            }
        }
    }

    /**
     * Initialize Firebase Cloud Messaging and retrieve the FCM token.
     * The token is saved to SharedPreferences and logged for debugging.
     */
    private fun initializeFirebaseMessaging() {
        FirebaseMessaging.getInstance().token.addOnCompleteListener { task ->
            if (!task.isSuccessful) {
                log.warn("Failed to get FCM token", task.exception)
                return@addOnCompleteListener
            }

            // Get the FCM token
            val token = task.result
            log.debug("FCM Token retrieved (length: ${token.length})")

            // Save the token to SharedPreferences
            saveFcmToken(token)
        }
    }

    /**
     * Save the FCM token to SharedPreferences.
     *
     * @param token The FCM token to save
     */
    private fun saveFcmToken(token: String) {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit {
            putString(Constants.KEY_FCM_TOKEN, token)
        }
        log.info("FCM token saved to SharedPreferences")
    }

    /**
     * Retrieve the saved FCM token from SharedPreferences.
     *
     * @return The saved FCM token, or null if not found
     */
    private fun getFcmToken(): String? {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getString(Constants.KEY_FCM_TOKEN, null)
    }

    /**
     * Helper function to update UI state efficiently
     */
    private inline fun updateUiState(update: MFADemoUiState.() -> MFADemoUiState) {
        uiState = uiState.update()
    }

    private fun setupBiometricPrompt() {
        val executor: Executor = ContextCompat.getMainExecutor(this)

        biometricPrompt = BiometricPrompt(
            this, executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    log.error("Biometric authentication error: $errString")
                    updateUiState {
                        copy(errorMessage = getString(R.string.error_biometric_auth, errString))
                    }
                }

                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    log.info("Biometric authentication succeeded")
                    completeTransaction(UserAction.VERIFY)
                }

                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    log.error("Biometric authentication failed")
                    updateUiState {
                        copy(errorMessage = getString(R.string.error_biometric_failed))
                    }
                }
            })

        promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(getString(R.string.biometric_title))
            .setSubtitle(getString(R.string.biometric_subtitle))
            .setNegativeButtonText(getString(R.string.biometric_negative_button))
            .build()
    }

    private fun handleApproveTransaction() {
        if (requiresBiometricAuth()) {
            biometricPrompt.authenticate(promptInfo)
        } else {
            completeTransaction(UserAction.VERIFY)
        }
    }

    private fun requiresBiometricAuth(): Boolean {
        val authenticator = mfaAuthenticatorDescriptor ?: return false
        val service = mfaService ?: return false

        return when (authenticator) {
            is CloudAuthenticator -> {
                currentPendingTransaction?.factorID?.let { factorId ->
                    authenticator.biometric?.id == factorId
                } ?: false
            }

            is OnPremiseAuthenticator -> {
                val factorTypeName = currentPendingTransaction?.factorType
                factorTypeName?.contains("face", ignoreCase = true) == true ||
                        factorTypeName?.contains("fingerprint", ignoreCase = true) == true
            }

            else -> false
        }
    }

    private fun requestCamera() {
        when (PackageManager.PERMISSION_GRANTED) {
            ContextCompat.checkSelfPermission(
                applicationContext,
                android.Manifest.permission.CAMERA
            ) -> {
                startQRCodeScanning()
            }

            else -> {
                requestPermissionLauncher.launch(
                    android.Manifest.permission.CAMERA
                )
            }
        }
    }

    private fun startQRCodeScanning() {
        val integrator = IntentIntegrator(this)
        integrator.setPrompt(getString(R.string.qr_scanner_prompt))
        integrator.setOrientationLocked(false)
        integrator.setTorchEnabled(false)
        integrator.initiateScan()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val intentResult: IntentResult? =
            IntentIntegrator.parseActivityResult(requestCode, resultCode, data)
        if (intentResult?.contents != null) {
            val qrCode = intentResult.contents
            log.debug("QR code scanned (length: ${qrCode.length})")
            lifecycleScope.launch {
                updateUiState { copy(isLoading = true, errorMessage = null) }

                try {
                    withContext(Dispatchers.IO) {
                        val result = MFARegistrationController(qrCode)
                            .initiate("IBM Verify SDK", pushToken = getFcmToken())
                            .onSuccess {
                                log.info("Success: ${it.accountName}")
                            }
                            .onFailure {
                                log.error("Failure: $it")
                                throw it
                            }

                        val mfaRegistrationProvider = result.getOrThrow()
                        log.info("Available enrollments: ${mfaRegistrationProvider.countOfAvailableEnrollments}")
                        mfaRegistrationProvider.enrollUserPresence()
                        mfaRegistrationProvider.enrollBiometric()
                        mfaRegistrationProvider.finalize()
                            .onSuccess {
                                log.info("Success: $it")
                                mfaAuthenticatorDescriptor = it
                                saveAuthenticator(it)
                                updateAuthenticatorInfo()
                                updateUiState {
                                    copy(successMessage = getString(R.string.success_authenticator_registered))
                                }
                            }
                            .onFailure {
                                log.error("Failure: $it")
                                throw it
                            }
                    }
                } catch (e: Exception) {
                    log.error("QR code registration failed", e)
                    val errorMsg = e.message?.let {
                        Json.decodeFromString<ErrorMessage>(it).errorDescription
                    } ?: run {
                        getString(R.string.error_unknown)
                    }
                    updateUiState {
                        copy(
                            errorMessage = getString(
                                R.string.error_registration_failed,
                                errorMsg
                            )
                        )
                    }
                } finally {
                    updateUiState { copy(isLoading = false) }
                }
            }
        }
    }

    private fun checkPendingTransaction(
        authenticatorId: String? = null,
        transactionId: String? = null
    ) {

        // The authenticator should usually be looked up with the authenticatorId, but because
        // this is a single-authenticator app, we can use the one that is registered.
        val authenticator = mfaAuthenticatorDescriptor
        if (authenticator == null) {
            updateUiState { copy(errorMessage = getString(R.string.error_no_authenticator)) }
            return
        }

        mfaService = MFAServiceController(authenticator).initiate()

        lifecycleScope.launch {
            updateUiState { copy(isLoading = true, errorMessage = null) }

            try {
                withContext(Dispatchers.IO) {
                    mfaService?.nextTransaction(transactionId)
                        ?.onSuccess { (transactions, count) ->
                            log.info("Success: (transactions=$transactions, count=$count)")
                            
                            // Extract the first transaction from the list
                            currentPendingTransaction = transactions.firstOrNull()
                            
                            if (currentPendingTransaction == null) {
                                // No valid transactions (all expired or none available)
                                val errorMsg = if (count > 0) {
                                    "All transactions have expired ($count total)"
                                } else {
                                    getString(R.string.error_no_pending_transactions)
                                }
                                updateUiState {
                                    copy(
                                        transactionMessage = "",
                                        transactionFactorType = "",
                                        hasTransaction = false,
                                        errorMessage = errorMsg
                                    )
                                }
                                return@onSuccess
                            }
                            
                            val message = currentPendingTransaction?.message
                                ?: "No transaction message"

                            val factorType = when (authenticator) {
                                is CloudAuthenticator -> {
                                    currentPendingTransaction?.factorID?.let { factorId ->
                                        when {
                                            authenticator.biometric?.id == factorId -> authenticator.biometric?.displayName
                                            authenticator.userPresence?.id == factorId -> authenticator.userPresence?.displayName
                                            else -> null
                                        }
                                    } ?: "Unknown"
                                }

                                is OnPremiseAuthenticator -> {
                                    currentPendingTransaction?.factorType ?: "Unknown"
                                }

                                else -> "Unknown"
                            }

                            updateUiState {
                                copy(
                                    transactionMessage = message,
                                    transactionFactorType = factorType,
                                    hasTransaction = true
                                )
                            }
                        }
                        ?.onFailure { error ->
                            log.error("Failed to fetch next transaction: $error")
                            // Extract messageDescription from ErrorMessage if available
                            val errorMsg = try {
                                error.message?.let { msg ->
                                    Json.decodeFromString<ErrorMessage>(msg).errorDescription
                                } ?: getString(R.string.error_no_pending_transactions)
                            } catch (jsonException: Exception) {
                                getString(R.string.error_no_pending_transactions)
                            }
                            updateUiState {
                                copy(
                                    transactionMessage = "",
                                    transactionFactorType = "",
                                    hasTransaction = false,
                                    errorMessage = errorMsg
                                )
                            }
                        }
                }
            } catch (e: Exception) {
                log.error("Failed to check transactions", e)
                updateUiState {
                    copy(
                        errorMessage = getString(
                            R.string.error_check_transactions_failed,
                            e.message ?: getString(R.string.error_unknown)
                        )
                    )
                }
            } finally {
                updateUiState { copy(isLoading = false) }
            }
        }
    }

    private fun completeTransaction(userAction: UserAction) {
        val authenticator = mfaAuthenticatorDescriptor
        val service = mfaService

        if (authenticator == null || service == null) {
            updateUiState { copy(errorMessage = getString(R.string.error_no_active_transaction)) }
            return
        }

        lifecycleScope.launch {
            updateUiState { copy(isLoading = true, errorMessage = null) }

            try {
                val result = withContext(Dispatchers.IO) {
                    when (authenticator) {
                        is CloudAuthenticator -> {
                            val factorId = currentPendingTransaction?.factorID
                            val factorType = when {
                                authenticator.biometric?.id == factorId -> authenticator.biometric?.let {
                                    FactorType.Biometric(
                                        it
                                    )
                                }

                                authenticator.userPresence?.id == factorId -> authenticator.userPresence?.let {
                                    FactorType.UserPresence(
                                        it
                                    )
                                }

                                else -> null
                            }

                            if (factorType != null && currentPendingTransaction != null) {
                                service.completeTransaction(currentPendingTransaction!!, userAction, factorType)
                                    .onSuccess {
                                        log.info("Success: ${currentPendingTransaction?.message}")
                                    }
                                    .onFailure {
                                        log.error("Failure: $it")
                                    }
                            } else {
                                Result.failure(IllegalStateException(getString(R.string.error_no_matching_factor)))
                            }
                        }

                        is OnPremiseAuthenticator -> {
                            val currentFactorType = currentPendingTransaction?.factorType
                                ?: return@withContext Result.failure<Unit>(
                                    IllegalStateException(getString(R.string.error_no_factor_type))
                                )

                            val matchingFactor: FactorType? = when {
                                authenticator.biometric?.let {
                                    val keyParts = it.keyName.split(".")
                                    keyParts.getOrNull(1)
                                        ?.equals(currentFactorType, ignoreCase = true) == true
                                } == true -> authenticator.biometric?.let { FactorType.Biometric(it) }

                                authenticator.userPresence?.let {
                                    val keyParts = it.keyName.split(".")
                                    keyParts.getOrNull(1)
                                        ?.equals(currentFactorType, ignoreCase = true) == true
                                } == true -> authenticator.userPresence?.let {
                                    FactorType.UserPresence(
                                        it
                                    )
                                }

                                else -> null
                            }

                            if (matchingFactor != null && currentPendingTransaction != null) {
                                service.completeTransaction(currentPendingTransaction!!, userAction, matchingFactor)
                                    .onSuccess {
                                        log.info("Success: ${currentPendingTransaction?.message}")
                                    }
                                    .onFailure {
                                        log.error("Failure: $it")
                                    }
                            } else {
                                Result.failure(
                                    IllegalStateException(
                                        getString(
                                            R.string.error_no_matching_factor_for_type,
                                            currentFactorType
                                        )
                                    )
                                )
                            }
                        }

                        else -> {
                            Result.failure(IllegalStateException(getString(R.string.error_unknown_authenticator_type)))
                        }
                    }
                }

                // Handle the result
                result.onSuccess {
                    val successMsg = if (userAction == UserAction.VERIFY) {
                        getString(R.string.success_transaction_approved)
                    } else {
                        getString(R.string.success_transaction_denied)
                    }

                    updateUiState {
                        copy(
                            transactionMessage = "",
                            transactionFactorType = "",
                            hasTransaction = false,
                            successMessage = successMsg
                        )
                    }
                }.onFailure { error ->
                    log.error("Failed to complete transaction", error)
                    // Extract messageDescription from ErrorMessage if available
                    val errorMsg = error.message?.let {
                        Json.decodeFromString<ErrorMessage>(it).errorDescription
                    } ?: run {
                        getString(R.string.error_unknown)
                    }
                    updateUiState {
                        copy(
                            errorMessage = getString(
                                R.string.error_complete_transaction_failed,
                                errorMsg
                            )
                        )
                    }
                }
            } finally {
                updateUiState { copy(isLoading = false) }
            }
        }
    }

    private fun updateAuthenticatorInfo() {
        val authenticator = mfaAuthenticatorDescriptor ?: return

        val (name, service) = when (authenticator) {
            is CloudAuthenticator -> authenticator.accountName to authenticator.serviceName
            is OnPremiseAuthenticator -> authenticator.accountName to authenticator.serviceName
            else -> return
        }

        updateUiState {
            copy(
                authenticatorName = name,
                serviceName = service,
                hasAuthenticator = true
            )
        }
    }

    private fun saveAuthenticator(authenticator: MFAAuthenticatorDescriptor) {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val editor = prefs.edit()

        try {
            when (authenticator) {
                is CloudAuthenticator -> {
                    val jsonString = json.encodeToString(authenticator)
                    editor.putString(KEY_AUTHENTICATOR, jsonString)
                    editor.putString(KEY_AUTHENTICATOR_TYPE, TYPE_CLOUD)
                    log.info("Saved CloudAuthenticator to SharedPreferences")
                }

                is OnPremiseAuthenticator -> {
                    val jsonString = json.encodeToString(authenticator)
                    editor.putString(KEY_AUTHENTICATOR, jsonString)
                    editor.putString(KEY_AUTHENTICATOR_TYPE, TYPE_ONPREM)
                    log.info("Saved OnPremiseAuthenticator to SharedPreferences")
                }
            }
            editor.apply()
        } catch (e: Exception) {
            log.error("Failed to save authenticator: ${e.message}", e)
        }
    }

    private fun loadAuthenticator() {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val jsonString = prefs.getString(KEY_AUTHENTICATOR, null)
        val type = prefs.getString(KEY_AUTHENTICATOR_TYPE, null)

        if (jsonString != null && type != null) {
            try {
                mfaAuthenticatorDescriptor = when (type) {
                    TYPE_CLOUD -> json.decodeFromString<CloudAuthenticator>(jsonString)
                    TYPE_ONPREM -> json.decodeFromString<OnPremiseAuthenticator>(jsonString)
                    else -> {
                        log.error("Unknown authenticator type: $type")
                        updateUiState {
                            copy(
                                errorMessage = getString(
                                    R.string.error_unknown_authenticator_type_load,
                                    type
                                )
                            )
                        }
                        return
                    }
                }
                log.info("Loaded authenticator from SharedPreferences")
                updateAuthenticatorInfo()
            } catch (e: Exception) {
                log.error("Failed to load authenticator: ${e.message}", e)
                updateUiState {
                    copy(
                        errorMessage = getString(
                            R.string.error_load_authenticator_failed,
                            e.message ?: getString(R.string.error_unknown)
                        )
                    )
                }
            }
        } else {
            log.info("No saved authenticator found")
            updateUiState { copy(hasAuthenticator = false) }
        }
    }

    private fun confirmDeleteAuthenticator() {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit {
            remove(KEY_AUTHENTICATOR)
            remove(KEY_AUTHENTICATOR_TYPE)
        }

        mfaAuthenticatorDescriptor = null
        mfaService = null

        updateUiState {
            copy(
                authenticatorName = "",
                serviceName = "",
                transactionMessage = "",
                transactionFactorType = "",
                hasAuthenticator = false,
                hasTransaction = false
            )
        }

        updateUiState {
            copy(
                showDeleteConfirmation = false,
                successMessage = getString(R.string.success_authenticator_deleted)
            )
        }

        log.info("Deleted authenticator from SharedPreferences")
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MFADemoScreen(
    uiState: MFADemoUiState,
    onScanQRCode: () -> Unit,
    onCheckTransactions: () -> Unit,
    onApproveTransaction: () -> Unit,
    onDenyTransaction: () -> Unit,
    onDeleteAuthenticator: () -> Unit,
    onConfirmDelete: () -> Unit,
    onDismissDeleteDialog: () -> Unit,
    onDismissError: () -> Unit,
    onDismissSuccess: () -> Unit
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("IBM Verify SDK MFA Demo")
                        Text(
                            text = "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
                            style = MaterialTheme.typography.labelSmall
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                    titleContentColor = MaterialTheme.colorScheme.onPrimaryContainer
                )
            )
        },
        floatingActionButton = {
            FloatingActionButton(
                onClick = onScanQRCode,
                containerColor = MaterialTheme.colorScheme.primary
            ) {
                Icon(
                    imageVector = Icons.Default.Add,
                    contentDescription = stringResource(R.string.content_desc_scan_qr)
                )
            }
        },
        snackbarHost = {
            uiState.errorMessage?.let { error ->
                androidx.compose.material3.Snackbar(
                    action = {
                        TextButton(onClick = onDismissError) {
                            Text(stringResource(R.string.button_dismiss))
                        }
                    },
                    modifier = Modifier.padding(16.dp),
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer
                ) {
                    Text(error)
                }
            }

            uiState.successMessage?.let { success ->
                androidx.compose.material3.Snackbar(
                    action = {
                        androidx.compose.material3.TextButton(onClick = onDismissSuccess) {
                            Text(stringResource(R.string.button_dismiss))
                        }
                    },
                    modifier = Modifier.padding(16.dp),
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer
                ) {
                    Text(success)
                }
            }
        }
    ) { paddingValues ->
        Box(modifier = Modifier.fillMaxSize()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(paddingValues)
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                AuthenticatorInfoCard(
                    authenticatorName = uiState.authenticatorName,
                    serviceName = uiState.serviceName
                )

                if (uiState.hasAuthenticator) {
                    Button(
                        onClick = onDeleteAuthenticator,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error
                        )
                    ) {
                        Text(stringResource(R.string.button_delete_authenticator))
                    }

                    Spacer(modifier = Modifier.height(24.dp))
                }

                Button(
                    onClick = onCheckTransactions,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                    enabled = uiState.hasAuthenticator
                ) {
                    Text(stringResource(R.string.button_check_transactions))
                }

                TransactionInfoCard(
                    transactionMessage = uiState.transactionMessage,
                    transactionFactorType = uiState.transactionFactorType
                )

                TransactionActionButtons(
                    hasTransaction = uiState.hasTransaction,
                    onDeny = onDenyTransaction,
                    onApprove = onApproveTransaction
                )
            }

            if (uiState.isLoading) {
                LoadingOverlay()
            }
        }

        // Delete confirmation dialog
        if (uiState.showDeleteConfirmation) {
            AlertDialog(
                onDismissRequest = onDismissDeleteDialog,
                title = { Text(stringResource(R.string.dialog_delete_title)) },
                text = { Text(stringResource(R.string.dialog_delete_message)) },
                confirmButton = {
                    TextButton(onClick = onConfirmDelete) {
                        Text(stringResource(R.string.dialog_delete_confirm))
                    }
                },
                dismissButton = {
                    TextButton(onClick = onDismissDeleteDialog) {
                        Text(stringResource(R.string.dialog_delete_cancel))
                    }
                }
            )
        }
    }
}

/**
 * Extracted composable for Authenticator Information Card
 */
@Composable
fun AuthenticatorInfoCard(
    authenticatorName: String,
    serviceName: String
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = stringResource(R.string.label_authenticator_info),
                style = MaterialTheme.typography.titleLarge
            )

            OutlinedTextField(
                value = authenticatorName,
                onValueChange = {},
                label = { Text(stringResource(R.string.label_authenticator_name)) },
                readOnly = true,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )

            OutlinedTextField(
                value = serviceName,
                onValueChange = {},
                label = { Text(stringResource(R.string.label_service_name)) },
                readOnly = true,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
        }
    }
}

/**
 * Extracted composable for Transaction Information Card
 */
@Composable
fun TransactionInfoCard(
    transactionMessage: String,
    transactionFactorType: String
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        elevation = CardDefaults.cardElevation(defaultElevation = 4.dp)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = stringResource(R.string.label_transaction_info),
                style = MaterialTheme.typography.titleLarge
            )

            OutlinedTextField(
                value = transactionMessage,
                onValueChange = {},
                label = { Text(stringResource(R.string.label_transaction_message)) },
                readOnly = true,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )

            OutlinedTextField(
                value = transactionFactorType,
                onValueChange = {},
                label = { Text(stringResource(R.string.label_factor_type)) },
                readOnly = true,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
        }
    }
}

/**
 * Extracted composable for Transaction Action Buttons
 */
@Composable
fun TransactionActionButtons(
    hasTransaction: Boolean,
    onDeny: () -> Unit,
    onApprove: () -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Button(
            onClick = onDeny,
            modifier = Modifier
                .weight(1f)
                .height(48.dp),
            enabled = hasTransaction,
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.error
            )
        ) {
            Text(stringResource(R.string.button_deny))
        }

        Button(
            onClick = onApprove,
            modifier = Modifier
                .weight(1f)
                .height(48.dp),
            enabled = hasTransaction
        ) {
            Text(stringResource(R.string.button_approve))
        }
    }
}

@Preview(showBackground = true, name = "Light Mode")
@Composable
fun AuthenticatorInfoCardPreview() {
    MFADemoTheme {
        AuthenticatorInfoCard(
            authenticatorName = "John Doe",
            serviceName = "IBM Verify"
        )
    }
}

@Preview(
    showBackground = true,
    name = "Dark Mode",
    uiMode = android.content.res.Configuration.UI_MODE_NIGHT_YES
)
@Composable
fun AuthenticatorInfoCardDarkPreview() {
    MFADemoTheme {
        AuthenticatorInfoCard(
            authenticatorName = "John Doe",
            serviceName = "IBM Verify"
        )
    }
}

@Preview(showBackground = true, name = "Light Mode")
@Composable
fun TransactionInfoCardPreview() {
    MFADemoTheme {
        TransactionInfoCard(
            transactionMessage = "Login to IBM Cloud",
            transactionFactorType = "User Presence"
        )
    }
}

@Preview(
    showBackground = true,
    name = "Dark Mode",
    uiMode = android.content.res.Configuration.UI_MODE_NIGHT_YES
)
@Composable
fun TransactionInfoCardDarkPreview() {
    MFADemoTheme {
        TransactionInfoCard(
            transactionMessage = "Login to IBM Cloud",
            transactionFactorType = "User Presence"
        )
    }
}

@Preview(showBackground = true, name = "Enabled")
@Composable
fun TransactionActionButtonsEnabledPreview() {
    MFADemoTheme {
        TransactionActionButtons(
            hasTransaction = true,
            onDeny = {},
            onApprove = {}
        )
    }
}

@Preview(showBackground = true, name = "Disabled")
@Composable
fun TransactionActionButtonsDisabledPreview() {
    MFADemoTheme {
        TransactionActionButtons(
            hasTransaction = false,
            onDeny = {},
            onApprove = {}
        )
    }
}

@Preview(showBackground = true)
@Composable
fun LoadingOverlayPreview() {
    MFADemoTheme {
        LoadingOverlay()
    }
}

/**
 * Extracted composable for Loading Overlay
 */
@Composable
fun LoadingOverlay() {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black.copy(alpha = 0.7f)),
        contentAlignment = Alignment.Center
    ) {
        CircularProgressIndicator(
            modifier = Modifier.size(64.dp),
            color = MaterialTheme.colorScheme.primary
        )
    }
}


