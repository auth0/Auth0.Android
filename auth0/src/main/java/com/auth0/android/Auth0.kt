package com.auth0.android

import android.content.Context
import androidx.annotation.VisibleForTesting
import com.auth0.android.request.DefaultClient
import com.auth0.android.request.NetworkingClient
import com.auth0.android.util.Auth0UserAgent
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.util.*
import java.util.concurrent.Executor
import java.util.concurrent.Executors

/**
 * Represents your Auth0 account information (clientId &amp; domain),
 * and it's used to obtain clients for Auth0's APIs.
 *
 * ```
 * val auth0 = Auth0.getInstance(context, "YOUR_CLIENT_ID", "YOUR_DOMAIN")
 *```
 *
 * This SDK only supports OIDC-Conformant clients, and will use Auth0's current authentication pipeline.
 * For more information, please see the [OIDC adoption guide](https://auth0.com/docs/api-auth/tutorials/adoption).
 *
 * @param clientId            of your Auth0 application
 * @param domainUrl           of your Auth0 account
 * @param configurationDomain where Auth0's configuration will be fetched, change it if using an on-premise Auth0 server. By default is Auth0 public cloud.
 */
public open class Auth0 private constructor(
    /**
     * @return your Auth0 application client identifier
     */
    public val clientId: String,
    private val domainUrl: HttpUrl,
    public val configurationDomain: String? = null,
) {
    public val domain: String = domainUrl.host
    private val configurationUrl: HttpUrl = ensureValidUrl(configurationDomain) ?: domainUrl

    /**
     * @return Auth0 user agent information sent in every request
     */
    public var auth0UserAgent: Auth0UserAgent = Auth0UserAgent()

    /**
     * The networking client instance used to make HTTP requests.
     */
    public var networkingClient: NetworkingClient = DefaultClient()


    /**
     * The single thread executor used to run tasks in the background throughout this Auth0 instance.
     */
    public val executor: Executor = Executors.newSingleThreadExecutor()

    /**
     * @return your Auth0 account domain url
     */
    public fun getDomainUrl(): String {
        return domainUrl.toString()
    }

    /**
     * @return your account configuration url
     */
    public fun getConfigurationUrl(): String {
        return configurationUrl.toString()
    }

    /**
     * Obtain the authorize URL for the current domain
     *
     * @return Url to call to perform the web flow of OAuth
     */
    public open val authorizeUrl: String
        get() = domainUrl.newBuilder()
            .addEncodedPathSegment("authorize")
            .build()
            .toString()

    /**
     * Obtain the logout URL for the current domain
     *
     * @return Url to call to perform the web logout
     */
    public open val logoutUrl: String
        get() = domainUrl.newBuilder()
            .addEncodedPathSegment("v2")
            .addEncodedPathSegment("logout")
            .build()
            .toString()


    public companion object {

        private var instance: Auth0? = null

        /**
         * The application context stored by the `getInstance` overloads that take a [Context]. Kept
         * in the companion object, not on the instance, because the instance is recreated when the
         * configuration changes. Only read by SDK features that need a context.
         */
        internal var applicationContext: Context? = null
            private set

        /**
         * Creates a new Auth0 instance with the 'com_auth0_client_id' and 'com_auth0_domain' values
         * defined in the project String resources file, if the instance with the same values doesn't exist yet and returns it.
         * If it already exists, it will return the existing instance.
         * If the values 'com_auth0_client_id' and 'com_auth0_domain' are not found in project String resources file, IllegalArgumentException will raise.
         *
         * Also stores the application context for SDK features that need one. Call it once at app
         * start, e.g. in `Application.onCreate`.
         *
         * @param context a valid context
         */
        @JvmStatic
        public fun getInstance(context: Context): Auth0 {
            val clientId = getResourceFromContext(context, "com_auth0_client_id")
            val domain = getResourceFromContext(context, "com_auth0_domain")
            return getInstance(context, clientId, domain, null)
        }

        /**
         * Creates a new Auth0 instance with the given clientId and domain, if it doesn't exist yet and returns it.
         * If it already exists, it will return the existing instance.
         *
         * Also stores the application context for SDK features that need one. Call it once at app
         * start, e.g. in `Application.onCreate`.
         *
         * @param context a valid context
         * @param clientId of your Auth0 application
         * @param domain of your Auth0 account
         */
        @JvmStatic
        public fun getInstance(context: Context, clientId: String, domain: String): Auth0 {
            return getInstance(context, clientId, domain, null)
        }

        /**
         * Creates a new Auth0 instance with the given clientId, domain and configurationDomain, if it doesn't exist yet and returns it.
         * If it already exists, it will return the existing instance.
         *
         * Also stores the application context (not the [context] itself, so an `Activity` can't
         * leak) for SDK features that need one. If [context] has no application context yet (e.g.
         * when called from `Application.attachBaseContext`), nothing is stored and any context
         * stored earlier is kept. Call it once at app start, e.g. in `Application.onCreate`.
         *
         * @param context a valid context
         * @param clientId of your Auth0 application
         * @param domain of your Auth0 account
         * @param configurationDomain where Auth0's configuration will be fetched
         */
        @JvmStatic
        public fun getInstance(
            context: Context,
            clientId: String,
            domain: String,
            configurationDomain: String?
        ): Auth0 {
            val auth0 = getOrCreateInstance(clientId, domain, configurationDomain)
            // Only an application context is stored, so an Activity can't leak. It's null before
            // the Application is attached (e.g. in attachBaseContext) and for test doubles; nothing
            // is stored then rather than throwing, which would break existing getInstance(context)
            // callers. Features that need the context fail later with a clear error.
            context.applicationContext?.let { applicationContext = it }
            return auth0
        }

        /**
         * Creates a new Auth0 instance with the given clientId and domain, if it doesn't exist yet and returns it.
         * If it already exists, it will return the existing instance.
         */
        @Deprecated(
            message = "Pass a Context: use Auth0.getInstance(context, clientId, domain) instead.",
            level = DeprecationLevel.WARNING
        )
        @JvmStatic
        public fun getInstance(
            clientId: String,
            domain: String
        ): Auth0 {
            return getOrCreateInstance(clientId, domain, null)
        }


        /**
         * Creates a new Auth0 instance with the given clientId, domain and configurationDomain, if it doesn't exist yet and returns it.
         * If it already exists, it will return the existing instance.
         */
        @Deprecated(
            message = "Pass a Context: use Auth0.getInstance(context, clientId, domain, configurationDomain) instead.",
            level = DeprecationLevel.WARNING
        )
        @JvmStatic
        public fun getInstance(
            clientId: String,
            domain: String,
            configurationDomain: String?
        ): Auth0 {
            return getOrCreateInstance(clientId, domain, configurationDomain)
        }

        /**
         * Creates or reuses the instance without touching the stored context. Used by the
         * `getInstance` overloads and by SDK code that restores an instance without a context
         * (e.g. after process death).
         */
        internal fun getOrCreateInstance(
            clientId: String,
            domain: String,
            configurationDomain: String?
        ): Auth0 {
            val domainUrl = ensureValidUrl(domain)
            requireNotNull(domainUrl) { String.format("Invalid domain url: '%s'", domain) }
            if (instance == null || instance?.clientId != clientId || instance?.domainUrl?.host != domainUrl.host || instance?.configurationDomain != configurationDomain) {
                instance = Auth0(clientId, domainUrl, configurationDomain)
            }
            return instance!!
        }

        /** Clears the stored application context and instance. For unit tests only. */
        @VisibleForTesting
        internal fun resetForTesting() {
            applicationContext = null
            instance = null
        }

        private fun getResourceFromContext(context: Context, resName: String): String {
            val stringRes = context.resources.getIdentifier(resName, "string", context.packageName)
            require(stringRes != 0) {
                String.format(
                    "The 'R.string.%s' value it's not defined in your project's resources file.",
                    resName
                )
            }
            return context.getString(stringRes)
        }

        private fun ensureValidUrl(url: String?): HttpUrl? {
            if (url == null) {
                return null
            }
            val normalizedUrl = url.lowercase(Locale.ROOT)
            require(!normalizedUrl.startsWith("http://")) { "Invalid domain url: '$url'. Only HTTPS domain URLs are supported. If no scheme is passed, HTTPS will be used." }
            val safeUrl =
                if (normalizedUrl.startsWith("https://")) normalizedUrl else "https://$normalizedUrl"
            return safeUrl.toHttpUrlOrNull()
        }
    }
}