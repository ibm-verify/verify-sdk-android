//
// Copyright contributors to the IBM Verify Authentication SDK for Android project
//
package com.ibm.security.verifysdk.authentication

import android.app.Activity
import android.content.ComponentName
import android.content.Intent
import android.content.pm.ActivityInfo
import android.net.Uri
import androidx.activity.ComponentActivity
import com.ibm.security.verifysdk.authentication.api.OAuthProvider
import com.ibm.security.verifysdk.core.AuthenticationException
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import java.net.URL

/**
 * Regression tests for the production crash
 * `Unable to resume activity {...AuthenticationActivity}` caused by
 * `ActivityNotFoundException: No Activity found to handle Intent { act=android.intent.action.VIEW dat= }`
 * thrown from `AuthenticationActivity.launchCustomTab()` during `onResume()`.
 *
 * The empty `dat=` in the crash report means the activity was resumed without the `url` extra
 * (for example a second instance started by the OAuth redirect) or that no browser could handle the
 * intent. Neither situation may crash the host application.
 *
 * These tests are written to FAIL before the fix and PASS afterwards. The sole exception is the
 * guard test for the happy path, which must pass both before and after.
 *
 * Robolectric does not throw `ActivityNotFoundException` for unresolvable intents unless
 * `checkActivities(true)` is set, so tests that model a real device enable it explicitly.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class AuthenticationActivityLaunchFailureTest {

    private val provider = OAuthProvider("test-client-id", "test-client-secret")
    private val authUrl = URL("https://example.com/oauth2/authorize")
    private val redirectUrl = "com.ibm.verify://oauth2redirect"

    private class LaunchOutcome(
        val controller: ActivityController<AuthenticationActivity>,
        val failure: Throwable?
    )

    /** Makes `startActivity` throw `ActivityNotFoundException` for unresolvable intents, as on a device. */
    private fun enforceActivityResolution() {
        shadowOf(RuntimeEnvironment.getApplication()).checkActivities(true)
    }

    /** Creates and resumes the activity, capturing anything thrown by the lifecycle instead of propagating it. */
    private fun launch(intent: Intent): LaunchOutcome {
        val controller = Robolectric.buildActivity(AuthenticationActivity::class.java, intent)
        val failure = try {
            controller.setup()
            null
        } catch (e: Throwable) {
            e
        }
        return LaunchOutcome(controller, failure)
    }

    private fun authorizationIntent(url: String? = "https://example.com/oauth2/authorize?client_id=test") =
        Intent().apply { url?.let { putExtra("url", it) } }

    // region AuthenticationActivity

    @Test
    fun `activity does not crash and cancels when started without an authorization url`() {
        enforceActivityResolution()

        val outcome = launch(authorizationIntent(url = null))

        assertNull("Activity must not throw from onResume but threw ${outcome.failure}", outcome.failure)
        val activity = outcome.controller.get()
        assertTrue("Activity must finish itself", activity.isFinishing)
        assertEquals(Activity.RESULT_CANCELED, shadowOf(activity).resultCode)
        assertNull(
            "No browser must be launched without an authorization url",
            shadowOf(activity).nextStartedActivity
        )
    }

    @Test
    fun `activity does not crash and cancels when the authorization url is blank`() {
        enforceActivityResolution()

        val outcome = launch(authorizationIntent(url = "   "))

        assertNull("Activity must not throw from onResume but threw ${outcome.failure}", outcome.failure)
        val activity = outcome.controller.get()
        assertTrue("Activity must finish itself", activity.isFinishing)
        assertEquals(Activity.RESULT_CANCELED, shadowOf(activity).resultCode)
    }

    @Test
    fun `activity does not crash and cancels when no browser can handle the authorization intent`() {
        // A valid url, but nothing on the device resolves the VIEW intent (no browser, work profile, MDM).
        enforceActivityResolution()

        val outcome = launch(authorizationIntent())

        assertNull("Activity must not throw from onResume but threw ${outcome.failure}", outcome.failure)
        val activity = outcome.controller.get()
        assertTrue("Activity must finish itself", activity.isFinishing)
        assertEquals(Activity.RESULT_CANCELED, shadowOf(activity).resultCode)
    }

    @Test
    fun `activity started by an OAuth redirect without a url never launches an empty browser intent`() {
        // Models a second AuthenticationActivity instance created by the redirect VIEW intent instead of
        // the redirect being delivered to the original instance via onNewIntent. Whether the fix fails
        // cleanly or forwards the redirect, it must never start a VIEW intent with blank data.
        enforceActivityResolution()
        val redirect = Intent(Intent.ACTION_VIEW, Uri.parse("$redirectUrl?code=sample_auth_code_123"))

        val outcome = launch(redirect)

        assertNull("Activity must not throw from onResume but threw ${outcome.failure}", outcome.failure)
        val activity = outcome.controller.get()
        assertTrue("Activity must finish itself", activity.isFinishing)

        val shadow = shadowOf(activity)
        var started = shadow.nextStartedActivity
        while (started != null) {
            val isEmptyView = started.action == Intent.ACTION_VIEW && started.dataString.isNullOrBlank()
            assertTrue("A VIEW intent with empty data was started: $started", !isEmptyView)
            started = shadow.nextStartedActivity
        }
    }

    @Test
    fun `activity launches the custom tab for a valid authorization url`() {
        // Guard test: must pass before and after the fix.
        val outcome = launch(authorizationIntent())

        assertNull("Happy path must not throw but threw ${outcome.failure}", outcome.failure)
        val activity = outcome.controller.get()
        val launched = shadowOf(activity).nextStartedActivity
        assertNotNull("Custom Tab must be launched", launched)
        assertEquals(Intent.ACTION_VIEW, launched.action)
        assertEquals("https://example.com/oauth2/authorize?client_id=test", launched.dataString)
        assertTrue("Activity waits for the redirect and must not finish yet", !activity.isFinishing)
    }

    // endregion

    // region Manifest

    @Test
    fun `AuthenticationActivity is declared singleTop so the redirect reuses the waiting instance`() {
        // Depends on the open decision to ship launchMode="singleTop" as the SDK default.
        val application = RuntimeEnvironment.getApplication()
        val info = application.packageManager.getActivityInfo(
            ComponentName(application, AuthenticationActivity::class.java), 0
        )

        assertEquals(ActivityInfo.LAUNCH_SINGLE_TOP, info.launchMode)
    }

    // endregion

    // region OAuthProvider end to end

    @Test
    fun `authorizeWithBrowser returns a launch failure instead of crashing when no browser can handle the intent`() = runTest {
        val host = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()

        val deferred = async {
            provider.authorizeWithBrowser(url = authUrl, redirectUrl = redirectUrl, activity = host)
        }
        testScheduler.runCurrent()

        // Run the real AuthenticationActivity with the intent the provider built, on a device that
        // cannot resolve the browser intent.
        val started = shadowOf(host).nextStartedActivityForResult
        assertNotNull("Provider must start AuthenticationActivity", started)
        enforceActivityResolution()
        val outcome = launch(started.intent)
        assertNull("AuthenticationActivity must not throw but threw ${outcome.failure}", outcome.failure)

        val activityShadow = shadowOf(outcome.controller.get())
        host.activityResultRegistry.dispatchResult(
            started.requestCode, activityShadow.resultCode, activityShadow.resultIntent
        )

        val result = deferred.await()
        assertTrue("Expected a failure result", result.isFailure)
        val error = result.exceptionOrNull()
        assertTrue("Expected AuthenticationException but got $error", error is AuthenticationException)
        assertEquals(
            "A launch failure must be distinguishable from a user cancellation (ISVSDKOP02)",
            "ISVSDKOP03", (error as AuthenticationException).error.id
        )
    }

    @Test
    fun `authorizeWithBrowser still reports a plain cancellation as ISVSDKOP02`() = runTest {
        val host = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()

        val deferred = async {
            provider.authorizeWithBrowser(url = authUrl, redirectUrl = redirectUrl, activity = host)
        }
        testScheduler.runCurrent()

        val started = shadowOf(host).nextStartedActivityForResult
        assertNotNull("Provider must start AuthenticationActivity", started)
        host.activityResultRegistry.dispatchResult(started.requestCode, Activity.RESULT_CANCELED, Intent())

        val error = deferred.await().exceptionOrNull()
        assertTrue("Expected AuthenticationException but got $error", error is AuthenticationException)
        assertEquals("ISVSDKOP02", (error as AuthenticationException).error.id)
    }

    @Test
    fun `launch failure result carries only the fixed error marker and no exception text`() {
        enforceActivityResolution()

        val outcome = launch(authorizationIntent())

        assertNull(outcome.failure)
        val resultIntent = shadowOf(outcome.controller.get()).resultIntent
        assertNotNull(resultIntent)
        assertEquals(
            AuthenticationActivity.ERROR_LAUNCH_FAILED,
            resultIntent.getStringExtra(AuthenticationActivity.EXTRA_ERROR)
        )
        assertEquals("Only the error marker may be returned", setOf(AuthenticationActivity.EXTRA_ERROR), resultIntent.extras?.keySet())
    }

    // endregion
}
