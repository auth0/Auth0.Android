package com.auth0.android

import android.content.Context
import android.content.res.Resources
import org.hamcrest.MatcherAssert.assertThat
import org.hamcrest.Matchers
import org.junit.After
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever
import org.robolectric.RobolectricTestRunner

/** The `getInstance` overloads that take a [Context] and store the application context. */
@RunWith(RobolectricTestRunner::class)
public class Auth0ContextTest {

    private lateinit var activityContext: Context
    private lateinit var applicationContext: Context

    @Before
    public fun setUp() {
        Auth0.resetForTesting()
        applicationContext = mock()
        activityContext = mock()
        whenever(activityContext.applicationContext).thenReturn(applicationContext)
    }

    @After
    public fun tearDown() {
        Auth0.resetForTesting()
    }

    @Test
    public fun `getInstance with a context stores the application context, not the context passed in`() {
        val auth0 = Auth0.getInstance(activityContext, CLIENT_ID, DOMAIN)

        assertThat(auth0.clientId, Matchers.`is`(CLIENT_ID))
        assertThat(auth0.domain, Matchers.`is`(DOMAIN))
        assertThat(Auth0.applicationContext, Matchers.sameInstance(applicationContext))
    }

    @Test
    public fun `getInstance stores nothing when the context has no application context`() {
        val unattached = mock<Context>()
        whenever(unattached.applicationContext).thenReturn(null)

        val auth0 = Auth0.getInstance(unattached, CLIENT_ID, DOMAIN)

        assertThat(auth0.clientId, Matchers.`is`(CLIENT_ID))
        assertThat(Auth0.applicationContext, Matchers.nullValue())
    }

    @Test
    public fun `a context without an application context keeps the one stored earlier`() {
        val unattached = mock<Context>()
        whenever(unattached.applicationContext).thenReturn(null)
        Auth0.getInstance(activityContext, CLIENT_ID, DOMAIN)

        Auth0.getInstance(unattached, CLIENT_ID, DOMAIN)

        assertThat(Auth0.applicationContext, Matchers.sameInstance(applicationContext))
    }

    @Test
    @Suppress("DEPRECATION")
    public fun `the context overloads return the same instance as the deprecated ones`() {
        val withContext = Auth0.getInstance(activityContext, CLIENT_ID, DOMAIN)

        assertThat(Auth0.getInstance(CLIENT_ID, DOMAIN), Matchers.sameInstance(withContext))
        assertThat(Auth0.getInstance(CLIENT_ID, DOMAIN, null), Matchers.sameInstance(withContext))
        assertThat(Auth0.getInstance(activityContext, CLIENT_ID, DOMAIN, null), Matchers.sameInstance(withContext))
    }

    @Test
    public fun `getInstance with a context and a configuration domain uses it`() {
        val auth0 = Auth0.getInstance(activityContext, CLIENT_ID, DOMAIN, CONFIG_DOMAIN)

        assertThat(auth0.configurationDomain, Matchers.`is`(CONFIG_DOMAIN))
        assertThat(auth0.getConfigurationUrl(), Matchers.`is`("https://$CONFIG_DOMAIN/"))
        assertThat(Auth0.applicationContext, Matchers.sameInstance(applicationContext))
    }

    @Test
    public fun `getInstance with only a context reads resources and stores the application context`() {
        val resources = mock<Resources>()
        whenever(activityContext.resources).thenReturn(resources)
        whenever(activityContext.packageName).thenReturn(PACKAGE_NAME)
        whenever(resources.getIdentifier(eq("com_auth0_client_id"), eq("string"), eq(PACKAGE_NAME))).thenReturn(222)
        whenever(resources.getIdentifier(eq("com_auth0_domain"), eq("string"), eq(PACKAGE_NAME))).thenReturn(333)
        whenever(activityContext.getString(222)).thenReturn(CLIENT_ID)
        whenever(activityContext.getString(333)).thenReturn(DOMAIN)

        val auth0 = Auth0.getInstance(activityContext)

        assertThat(auth0.clientId, Matchers.`is`(CLIENT_ID))
        assertThat(auth0.getDomainUrl(), Matchers.`is`("https://$DOMAIN/"))
        assertThat(Auth0.applicationContext, Matchers.sameInstance(applicationContext))
    }

    @Test
    @Suppress("DEPRECATION")
    public fun `the stored context survives instance recreation`() {
        val first = Auth0.getInstance(activityContext, CLIENT_ID, DOMAIN)

        val second = Auth0.getInstance("OTHER_CLIENT_ID", DOMAIN)

        assertThat(second, Matchers.not(Matchers.sameInstance(first)))
        assertThat(Auth0.applicationContext, Matchers.sameInstance(applicationContext))
    }

    @Test
    @Suppress("DEPRECATION")
    public fun `the deprecated overloads don't store a context`() {
        Auth0.getInstance(CLIENT_ID, DOMAIN)
        Auth0.getInstance(CLIENT_ID, DOMAIN, CONFIG_DOMAIN)

        assertThat(Auth0.applicationContext, Matchers.nullValue())
    }

    @Test
    public fun `an invalid domain throws and stores no context`() {
        assertThrows(IllegalArgumentException::class.java) {
            Auth0.getInstance(activityContext, CLIENT_ID, "http://$DOMAIN")
        }

        assertThat(Auth0.applicationContext, Matchers.nullValue())
    }

    @Test
    public fun `resetForTesting clears the stored context and instance`() {
        val first = Auth0.getInstance(activityContext, CLIENT_ID, DOMAIN)

        Auth0.resetForTesting()

        assertThat(Auth0.applicationContext, Matchers.nullValue())
        assertThat(Auth0.getInstance(activityContext, CLIENT_ID, DOMAIN), Matchers.not(Matchers.sameInstance(first)))
    }

    private companion object {
        private const val CLIENT_ID = "CLIENT_ID"
        private const val DOMAIN = "samples.auth0.com"
        private const val CONFIG_DOMAIN = "config.mydomain.com"
        private const val PACKAGE_NAME = "com.sample.app"
    }
}
