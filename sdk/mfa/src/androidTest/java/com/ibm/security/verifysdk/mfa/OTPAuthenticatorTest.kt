/*
 * Copyright contributors to the IBM Verify SDK for Android project
 */

package com.ibm.security.verifysdk.mfa

import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class OTPAuthenticatorTest {

    private companion object {
        // Generated at runtime so no secret literal is committed to source control.
        private val TEST_TOTP_SECRET = (1..16).map { "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".random() }.joinToString("")
        private val TEST_HOTP_SECRET = (1..16).map { "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".random() }.joinToString("")

        // Shared by the BOI_UAT-style JSON fixtures.
        private val BOI_UAT_TEST_SECRET = (1..32).map { "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".random() }.joinToString("")
    }

    @Test
    fun constructor_withTOTP_shouldCreateInstance() {
        // Given
        val totp = TOTPFactorInfo(secret = TEST_TOTP_SECRET)

        // When
        val authenticator = OTPAuthenticator(
            serviceName = "TestService",
            accountName = "test@example.com",
            totp = totp
        )

        // Then
        assertNotNull(authenticator.id)
        assertEquals("TestService", authenticator.serviceName)
        assertEquals("test@example.com", authenticator.accountName)
        assertEquals(totp, authenticator.totp)
        assertNull(authenticator.hotp)
    }

    @Test
    fun constructor_withHOTP_shouldCreateInstance() {
        // Given
        val hotp = HOTPFactorInfo(secret = TEST_HOTP_SECRET)

        // When
        val authenticator = OTPAuthenticator(
            serviceName = "TestService",
            accountName = "test@example.com",
            hotp = hotp
        )

        // Then
        assertNotNull(authenticator.id)
        assertEquals("TestService", authenticator.serviceName)
        assertEquals("test@example.com", authenticator.accountName)
        assertNull(authenticator.totp)
        assertEquals(hotp, authenticator.hotp)
    }

    @Test
    fun constructor_withCustomId_shouldSetId() {
        // Given
        val customId = "custom-id-123"
        val totp = TOTPFactorInfo(secret = TEST_TOTP_SECRET)

        // When
        val authenticator = OTPAuthenticator(
            id = customId,
            serviceName = "TestService",
            accountName = "test@example.com",
            totp = totp
        )

        // Then
        assertEquals(customId, authenticator.id)
    }

    @Test(expected = IllegalArgumentException::class)
    fun constructor_withoutTOTPOrHOTP_shouldThrowException() {
        // When
        OTPAuthenticator(
            serviceName = "TestService",
            accountName = "test@example.com"
        )
    }

    @Test
    fun constructor_withBothTOTPAndHOTP_shouldCreateInstance() {
        // Given
        val totp = TOTPFactorInfo(secret = TEST_TOTP_SECRET)
        val hotp = HOTPFactorInfo(secret = TEST_HOTP_SECRET)

        // When
        val authenticator = OTPAuthenticator(
            serviceName = "TestService",
            accountName = "test@example.com",
            totp = totp,
            hotp = hotp
        )

        // Then
        assertNotNull(authenticator.totp)
        assertNotNull(authenticator.hotp)
    }

    @Test
    fun fromQRScan_withValidTOTPUri_shouldCreateAuthenticator() {
        // Given
        val qrCode = "otpauth://totp/TestService:user@example.com?secret=$TEST_TOTP_SECRET&algorithm=SHA1&digits=6&period=30"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull(authenticator)
        assertEquals("TestService", authenticator?.serviceName)
        assertEquals("user@example.com", authenticator?.accountName)
        assertNotNull(authenticator?.totp)
        assertNull(authenticator?.hotp)
    }

    @Test
    fun fromQRScan_withValidHOTPUri_shouldCreateAuthenticator() {
        // Given
        val qrCode = "otpauth://hotp/TestService:user@example.com?secret=$TEST_HOTP_SECRET&algorithm=SHA1&digits=6&counter=0"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull(authenticator)
        assertEquals("TestService", authenticator?.serviceName)
        assertEquals("user@example.com", authenticator?.accountName)
        assertNull(authenticator?.totp)
        assertNotNull(authenticator?.hotp)
    }

    @Test
    fun fromQRScan_withInvalidUri_shouldReturnNull() {
        // Given
        val qrCode = "invalid://uri"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNull(authenticator)
    }

    @Test
    fun fromQRScan_withMissingSecret_shouldReturnNull() {
        // Given
        val qrCode = "otpauth://totp/TestService:user@example.com?algorithm=SHA1&digits=6&period=30"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNull(authenticator)
    }

    @Test
    fun fromQRScan_withEmptySecret_shouldReturnNull() {
        // Given
        val qrCode = "otpauth://totp/TestService:user@example.com?secret=&algorithm=SHA1&digits=6&period=30"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNull(authenticator)
    }

    @Test
    fun fromQRScan_withBlankSecret_shouldReturnNull() {
        // Given
        val qrCode = "otpauth://totp/TestService:user@example.com?secret=%20%20&algorithm=SHA1&digits=6&period=30"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNull(authenticator)
    }

    @Test
    fun fromQRScan_withSHA256Algorithm_shouldCreateAuthenticator() {
        // Given
        val qrCode = "otpauth://totp/TestService:user@example.com?secret=$TEST_TOTP_SECRET&algorithm=SHA256&digits=6&period=30"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull(authenticator)
        assertEquals(HashAlgorithmType.SHA256, authenticator?.totp?.algorithm)
    }

    @Test
    fun fromQRScan_with8Digits_shouldCreateAuthenticator() {
        // Given
        val qrCode = "otpauth://totp/TestService:user@example.com?secret=$TEST_TOTP_SECRET&algorithm=SHA1&digits=8&period=30"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull(authenticator)
        assertEquals(8, authenticator?.totp?.digits)
    }

    @Test
    fun fromQRScan_withCustomPeriod_shouldCreateAuthenticator() {
        // Given
        val qrCode = "otpauth://totp/TestService:user@example.com?secret=$TEST_TOTP_SECRET&algorithm=SHA1&digits=6&period=60"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull(authenticator)
        assertEquals(60, authenticator?.totp?.period)
    }

    @Test
    fun fromQRScan_withPercentEncodedLabel_shouldDecodeCorrectly() {
        // Given
        val qrCode = "otpauth://totp/Test%20Service:user%40example.com?secret=$TEST_TOTP_SECRET&algorithm=SHA1&digits=6&period=30"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull(authenticator)
        assertEquals("Test Service", authenticator?.serviceName)
        assertEquals("user@example.com", authenticator?.accountName)
    }

    @Test
    fun fromQRScan_withOnlyServiceName_shouldUseServiceNameAsAccountName() {
        // Given
        val qrCode = "otpauth://totp/TestService?secret=$TEST_TOTP_SECRET&algorithm=SHA1&digits=6&period=30"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull(authenticator)
        assertEquals("TestService", authenticator?.serviceName)
        assertEquals("TestService", authenticator?.accountName)
    }

    @Test
    fun fromQRScan_withDefaultValues_shouldUseDefaults() {
        // Given - Minimal QR code with only required parameters
        val qrCode = "otpauth://totp/TestService:user@example.com?secret=$TEST_TOTP_SECRET"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull(authenticator)
        assertEquals(6, authenticator?.totp?.digits)
        assertEquals(30, authenticator?.totp?.period)
        assertEquals(HashAlgorithmType.SHA1, authenticator?.totp?.algorithm)
    }

    @Test
    fun serialization_withTOTP_shouldSerializeAndDeserialize() {
        // Given
        val totp = TOTPFactorInfo(secret = TEST_TOTP_SECRET)
        val authenticator = OTPAuthenticator(
            serviceName = "TestService",
            accountName = "test@example.com",
            totp = totp
        )
        val json = Json { prettyPrint = true }

        // When
        val serialized = json.encodeToString(authenticator)
        val deserialized = json.decodeFromString<OTPAuthenticator>(serialized)

        // Then
        assertEquals(authenticator.id, deserialized.id)
        assertEquals(authenticator.serviceName, deserialized.serviceName)
        assertEquals(authenticator.accountName, deserialized.accountName)
        assertNotNull(deserialized.totp)
        assertNull(deserialized.hotp)
    }

    @Test
    fun serialization_withHOTP_shouldSerializeAndDeserialize() {
        // Given
        val hotp = HOTPFactorInfo(secret = TEST_HOTP_SECRET)
        val authenticator = OTPAuthenticator(
            serviceName = "TestService",
            accountName = "test@example.com",
            hotp = hotp
        )
        val json = Json { prettyPrint = true }

        // When
        val serialized = json.encodeToString(authenticator)
        val deserialized = json.decodeFromString<OTPAuthenticator>(serialized)

        // Then
        assertEquals(authenticator.id, deserialized.id)
        assertEquals(authenticator.serviceName, deserialized.serviceName)
        assertEquals(authenticator.accountName, deserialized.accountName)
        assertNull(deserialized.totp)
        assertNotNull(deserialized.hotp)
    }

    @Test
    fun implementsAuthenticatorDescriptor_shouldHaveRequiredProperties() {
        // Given
        val totp = TOTPFactorInfo(secret = TEST_TOTP_SECRET)
        val authenticator: AuthenticatorDescriptor = OTPAuthenticator(
            serviceName = "TestService",
            accountName = "test@example.com",
            totp = totp
        )

        // Then
        assertNotNull(authenticator.id)
        assertNotNull(authenticator.serviceName)
        assertNotNull(authenticator.accountName)
    }

    @Test
    fun accountName_shouldBeMutable() {
        // Given
        val totp = TOTPFactorInfo(secret = TEST_TOTP_SECRET)
        val authenticator = OTPAuthenticator(
            serviceName = "TestService",
            accountName = "original@example.com",
            totp = totp
        )

        // When
        authenticator.accountName = "updated@example.com"

        // Then
        assertEquals("updated@example.com", authenticator.accountName)
    }

    @Test
    fun copy_shouldCreateNewInstanceWithSameValues() {
        // Given
        val totp = TOTPFactorInfo(secret = TEST_TOTP_SECRET)
        val original = OTPAuthenticator(
            serviceName = "TestService",
            accountName = "test@example.com",
            totp = totp
        )

        // When
        val copy = original.copy()

        // Then
        assertEquals(original.id, copy.id)
        assertEquals(original.serviceName, copy.serviceName)
        assertEquals(original.accountName, copy.accountName)
        assertEquals(original.totp, copy.totp)
    }

    @Test
    fun equals_withSameValues_shouldReturnTrue() {
        // Given
        val id = "test-id"
        val totp = TOTPFactorInfo(secret = TEST_TOTP_SECRET)
        val authenticator1 = OTPAuthenticator(
            id = id,
            serviceName = "TestService",
            accountName = "test@example.com",
            totp = totp
        )
        val authenticator2 = OTPAuthenticator(
            id = id,
            serviceName = "TestService",
            accountName = "test@example.com",
            totp = totp
        )

        // Then
        assertEquals(authenticator1, authenticator2)
    }

    @Test
    fun hashCode_withSameValues_shouldReturnSameHashCode() {
        // Given
        val id = "test-id"
        val totp = TOTPFactorInfo(secret = TEST_TOTP_SECRET)
        val authenticator1 = OTPAuthenticator(
            id = id,
            serviceName = "TestService",
            accountName = "test@example.com",
            totp = totp
        )
        val authenticator2 = OTPAuthenticator(
            id = id,
            serviceName = "TestService",
            accountName = "test@example.com",
            totp = totp
        )

        // Then
        assertEquals(authenticator1.hashCode(), authenticator2.hashCode())
    }

    @Test
    fun toString_shouldContainAuthenticatorInformation() {
        // Given
        val totp = TOTPFactorInfo(secret = TEST_TOTP_SECRET)
        val authenticator = OTPAuthenticator(
            serviceName = "TestService",
            accountName = "test@example.com",
            totp = totp
        )

        // When
        val result = authenticator.toString()

        // Then
        assertTrue(result.contains("OTPAuthenticator"))
    }

    @Test
    fun fromQRScan_withBOIUATData_shouldCreateAuthenticator() {
        // Given - Real-world data from BOI_UAT system with escaped slashes as received
        val jsonData = """
        {
           "period":"30",
           "secretKeyUrl":"otpauth:\/\/totp\/BOI_UAT:rs1005312neu?secret=$BOI_UAT_TEST_SECRET&issuer=BOI_UAT",
           "secretKey":"$BOI_UAT_TEST_SECRET",
           "digits":"6",
           "username":"rs1005312neu",
           "algorithm":"HmacSHA1"
        }
        """.trimIndent()
        
        // Parse JSON to extract values
        val json = Json { ignoreUnknownKeys = true }
        val jsonObject = json.parseToJsonElement(jsonData).jsonObject
        val secretKeyUrl = jsonObject["secretKeyUrl"]?.jsonPrimitive?.content ?: ""
        val expectedSecret = jsonObject["secretKey"]?.jsonPrimitive?.content ?: ""
        val expectedDigits = jsonObject["digits"]?.jsonPrimitive?.content?.toIntOrNull() ?: 6
        val expectedPeriod = jsonObject["period"]?.jsonPrimitive?.content?.toIntOrNull() ?: 30
        val expectedUsername = jsonObject["username"]?.jsonPrimitive?.content ?: ""

        // When
        val authenticator = OTPAuthenticator.fromQRScan(secretKeyUrl)

        // Then
        assertNotNull("Authenticator should be created from BOI_UAT data", authenticator)
        assertEquals("BOI_UAT", authenticator?.serviceName)
        assertEquals(expectedUsername, authenticator?.accountName)
        assertNotNull("TOTP factor should be present", authenticator?.totp)
        assertNull("HOTP factor should not be present", authenticator?.hotp)
        
        // Verify TOTP configuration matches JSON data
        authenticator?.totp?.let { totp ->
            assertEquals(expectedSecret, totp.secret)
            assertEquals(expectedDigits, totp.digits)
            assertEquals(expectedPeriod, totp.period)
            assertEquals(HashAlgorithmType.SHA1, totp.algorithm)
            
            // Verify that a passcode can be generated
            val passcode = totp.generatePasscode()
            assertNotNull("Passcode should be generated", passcode)
            assertEquals(expectedDigits, passcode.length)
            assertTrue("Passcode should contain only digits", passcode.all { it.isDigit() })
        }
    }

    @Test
    fun constructor_withBOIUATData_shouldCreateAuthenticator() {
        // Given - Real-world data from BOI_UAT system
        val jsonData = """
        {
           "period":"30",
           "secretKeyUrl":"otpauth:\/\/totp\/BOI_UAT:rs1005312neu?secret=$BOI_UAT_TEST_SECRET&issuer=BOI_UAT",
           "secretKey":"$BOI_UAT_TEST_SECRET",
           "digits":"6",
           "username":"rs1005312neu",
           "algorithm":"HmacSHA1"
        }
        """.trimIndent()
        
        // Parse JSON to extract values
        val json = Json { ignoreUnknownKeys = true }
        val jsonObject = json.parseToJsonElement(jsonData).jsonObject
        val secret = jsonObject["secretKey"]?.jsonPrimitive?.content ?: ""
        val digits = jsonObject["digits"]?.jsonPrimitive?.content?.toIntOrNull() ?: 6
        val period = jsonObject["period"]?.jsonPrimitive?.content?.toIntOrNull() ?: 30
        val username = jsonObject["username"]?.jsonPrimitive?.content ?: ""
        
        // Create authenticator directly from parsed JSON data
        val totp = TOTPFactorInfo(
            secret = secret,
            algorithm = HashAlgorithmType.SHA1,
            digits = digits,
            period = period
        )

        // When
        val authenticator = OTPAuthenticator(
            serviceName = "BOI_UAT",
            accountName = username,
            totp = totp
        )

        // Then
        assertNotNull(authenticator.id)
        assertEquals("BOI_UAT", authenticator.serviceName)
        assertEquals(username, authenticator.accountName)
        assertNotNull(authenticator.totp)
        assertNull(authenticator.hotp)
        
        // Verify TOTP configuration matches JSON data
        assertEquals(secret, authenticator.totp?.secret)
        assertEquals(digits, authenticator.totp?.digits)
        assertEquals(period, authenticator.totp?.period)
        assertEquals(HashAlgorithmType.SHA1, authenticator.totp?.algorithm)
        
        // Verify that a passcode can be generated
        val passcode = authenticator.totp?.generatePasscode()
        assertNotNull("Passcode should be generated", passcode)
        assertEquals(digits, passcode?.length)
        assertTrue("Passcode should contain only digits", passcode?.all { it.isDigit() } == true)
    }

    // ========================================
    // HMAC Algorithm Tests with QR Code URIs
    // ========================================

    @Test
    fun fromQRScan_withTOTPAndHmacSHA1_shouldCreateAuthenticator() {
        // Given
        val qrCode = "otpauth://totp/TestService:user@example.com?secret=$TEST_TOTP_SECRET&algorithm=HmacSHA1&digits=6&period=30"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull("Authenticator should be created", authenticator)
        assertNotNull("TOTP should be present", authenticator?.totp)
        assertEquals("HmacSHA1", authenticator?.totp?.algorithm.toString())
        
        // Verify passcode generation works
        val passcode = authenticator?.totp?.generatePasscode()
        assertNotNull("Passcode should be generated", passcode)
        assertEquals(6, passcode?.length)
        assertTrue("Passcode should contain only digits", passcode?.all { it.isDigit() } == true)
    }

    @Test
    fun fromQRScan_withTOTPAndHmacSHA256_shouldCreateAuthenticator() {
        // Given
        val qrCode = "otpauth://totp/TestService:user@example.com?secret=$TEST_TOTP_SECRET&algorithm=HmacSHA256&digits=6&period=30"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull("Authenticator should be created", authenticator)
        assertNotNull("TOTP should be present", authenticator?.totp)
        assertEquals("HmacSHA256", authenticator?.totp?.algorithm.toString())
        
        // Verify passcode generation works
        val passcode = authenticator?.totp?.generatePasscode()
        assertNotNull("Passcode should be generated", passcode)
        assertEquals(6, passcode?.length)
        assertTrue("Passcode should contain only digits", passcode?.all { it.isDigit() } == true)
    }

    @Test
    fun fromQRScan_withTOTPAndHmacSHA512_shouldCreateAuthenticator() {
        // Given
        val qrCode = "otpauth://totp/TestService:user@example.com?secret=$TEST_TOTP_SECRET&algorithm=HmacSHA512&digits=6&period=30"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull("Authenticator should be created", authenticator)
        assertNotNull("TOTP should be present", authenticator?.totp)
        assertEquals("HmacSHA512", authenticator?.totp?.algorithm.toString())
        
        // Verify passcode generation works
        val passcode = authenticator?.totp?.generatePasscode()
        assertNotNull("Passcode should be generated", passcode)
        assertEquals(6, passcode?.length)
        assertTrue("Passcode should contain only digits", passcode?.all { it.isDigit() } == true)
    }

    @Test
    fun fromQRScan_withHOTPAndHmacSHA1_shouldCreateAuthenticator() {
        // Given
        val qrCode = "otpauth://hotp/TestService:user@example.com?secret=$TEST_HOTP_SECRET&algorithm=HmacSHA1&digits=6&counter=0"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull("Authenticator should be created", authenticator)
        assertNotNull("HOTP should be present", authenticator?.hotp)
        assertEquals("HmacSHA1", authenticator?.hotp?.algorithm.toString())
        
        // Verify passcode generation works
        val passcode = authenticator?.hotp?.generatePasscode(incrementCounter = false)
        assertNotNull("Passcode should be generated", passcode)
        assertEquals(6, passcode?.length)
        assertTrue("Passcode should contain only digits", passcode?.all { it.isDigit() } == true)
    }

    @Test
    fun fromQRScan_withHOTPAndHmacSHA256_shouldCreateAuthenticator() {
        // Given
        val qrCode = "otpauth://hotp/TestService:user@example.com?secret=$TEST_HOTP_SECRET&algorithm=HmacSHA256&digits=6&counter=0"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull("Authenticator should be created", authenticator)
        assertNotNull("HOTP should be present", authenticator?.hotp)
        assertEquals("HmacSHA256", authenticator?.hotp?.algorithm.toString())
        
        // Verify passcode generation works
        val passcode = authenticator?.hotp?.generatePasscode(incrementCounter = false)
        assertNotNull("Passcode should be generated", passcode)
        assertEquals(6, passcode?.length)
        assertTrue("Passcode should contain only digits", passcode?.all { it.isDigit() } == true)
    }

    @Test
    fun fromQRScan_withHOTPAndHmacSHA512_shouldCreateAuthenticator() {
        // Given
        val qrCode = "otpauth://hotp/TestService:user@example.com?secret=$TEST_HOTP_SECRET&algorithm=HmacSHA512&digits=6&counter=0"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull("Authenticator should be created", authenticator)
        assertNotNull("HOTP should be present", authenticator?.hotp)
        assertEquals("HmacSHA512", authenticator?.hotp?.algorithm.toString())
        
        // Verify passcode generation works
        val passcode = authenticator?.hotp?.generatePasscode(incrementCounter = false)
        assertNotNull("Passcode should be generated", passcode)
        assertEquals(6, passcode?.length)
        assertTrue("Passcode should contain only digits", passcode?.all { it.isDigit() } == true)
    }

    @Test
    fun fromQRScan_withBOIUATDataAndHmacSHA512InURL_shouldCreateAuthenticatorWith8Digits() {
        // Given - BOI_UAT data with algorithm and digits in the QR code URL
        val qrCode = "otpauth://totp/BOI_UAT:rs1005312neu?secret=$BOI_UAT_TEST_SECRET&issuer=BOI_UAT&algorithm=HmacSHA512&digits=8&period=30"

        // When
        val authenticator = OTPAuthenticator.fromQRScan(qrCode)

        // Then
        assertNotNull("Authenticator should be created", authenticator)
        assertEquals("BOI_UAT", authenticator?.serviceName)
        assertEquals("rs1005312neu", authenticator?.accountName)
        assertNotNull("TOTP factor should be present", authenticator?.totp)
        assertNull("HOTP factor should not be present", authenticator?.hotp)

        // Verify TOTP configuration matches the QR code parameters
        authenticator?.totp?.let { totp ->
            assertEquals("Secret should match", BOI_UAT_TEST_SECRET, totp.secret)
            assertEquals("Algorithm should be HmacSHA512", "HmacSHA512", totp.algorithm.toString())
            assertEquals("Digits should be 8", 8, totp.digits)
            assertEquals("Period should be 30", 30, totp.period)

            // Verify that a passcode can be generated
            val passcode = totp.generatePasscode()
            assertNotNull("Passcode should be generated", passcode)
            assertEquals("Passcode length should be 8 digits", 8, passcode.length)
            assertTrue("Passcode should contain only digits", passcode.all { it.isDigit() })
        }
    }
}
