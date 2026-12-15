package com.auth0.android.provider;

import static androidx.test.espresso.intent.matcher.IntentMatchers.hasFlag;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.core.Is.is;
import static org.hamcrest.core.Is.isA;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import androidx.activity.result.ActivityResultLauncher;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.graphics.Color;
import android.net.Uri;

import androidx.annotation.NonNull;
import androidx.browser.auth.AuthTabIntent;
import androidx.browser.customtabs.CustomTabsCallback;
import androidx.browser.customtabs.CustomTabsClient;
import androidx.browser.customtabs.CustomTabsIntent;
import androidx.browser.customtabs.CustomTabsServiceConnection;
import androidx.browser.customtabs.CustomTabsSession;
import androidx.browser.trusted.TrustedWebActivityIntentBuilder;

import com.auth0.android.authentication.AuthenticationException;
import com.auth0.android.request.internal.ThreadSwitcher;
import com.google.androidbrowserhelper.trusted.TwaLauncher;
import com.google.androidbrowserhelper.trusted.splashscreens.SplashScreenStrategy;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.MockitoAnnotations;
import org.mockito.quality.Strictness;
import org.mockito.stubbing.Answer;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

@RunWith(RobolectricTestRunner.class)
public class CustomTabsControllerTest {

    private static final String DEFAULT_BROWSER_PACKAGE = "com.auth0.browser";
    private static final long MAX_TEST_WAIT_TIME_MS = 2000;
    private static final String AUTH_URL_WITH_REDIRECT =
            "https://example.auth0.com/authorize?redirect_uri=myapp%3A%2F%2Fcallback";

    private Context context;
    private MockedStatic<CustomTabsClient> customTabsClientMock;
    @Mock
    private Uri uri;
    @Mock
    private TwaLauncher twaLauncher;
    @Mock
    private CustomTabsClient customTabsClient;
    @Captor
    private ArgumentCaptor<Intent> launchIntentCaptor;
    @Captor
    private ArgumentCaptor<Intent> serviceIntentCaptor;
    @Captor
    private ArgumentCaptor<CustomTabsServiceConnection> serviceConnectionCaptor;

    private ThreadSwitcher mockThreadSwitcher;

    private CustomTabsController controller;


    @After
    public void tearDown() {
        if (customTabsClientMock != null) {
            customTabsClientMock.close();
            customTabsClientMock = null;
        }
    }

    @Before
    public void setUp() {
        MockitoAnnotations.openMocks(this);
        Activity activity = Robolectric.setupActivity(Activity.class);
        context = spy(activity);
        mockThreadSwitcher = spy(new ThreadSwitcher() {
            @Override
            public void mainThread(@NonNull Runnable runnable) {
                runnable.run();
            }

            @Override
            public void backgroundThread(@NonNull Runnable runnable) {
                runnable.run();
            }
        });

        //By default, a "compatible" browser is available
        BrowserPicker browserPicker = mock(BrowserPicker.class);
        when(browserPicker.getBestBrowserPackage(context.getPackageManager())).thenReturn(DEFAULT_BROWSER_PACKAGE);
        CustomTabsOptions ctOptions = CustomTabsOptions.newBuilder().withBrowserPicker(browserPicker).build();

        controller = new CustomTabsController(context, ctOptions, twaLauncher, null);
    }

    @Test
    public void shouldUnbind() throws Exception {
        bindService(controller, true);
        connectBoundService();

        controller.unbindService();
        verify(context).unbindService(serviceConnectionCaptor.capture());
        final CustomTabsServiceConnection connection = serviceConnectionCaptor.getValue();
        CustomTabsServiceConnection controllerConnection = controller;
        assertThat(connection, is(equalTo(controllerConnection)));
    }

    @Test
    public void shouldUnbindTwa() throws Exception {
        controller.launchedAsTwa = true;
        bindService(controller, true);
        connectBoundService();

        controller.unbindService();
        verify(context).unbindService(serviceConnectionCaptor.capture());
        verify(twaLauncher).destroy();
        final CustomTabsServiceConnection connection = serviceConnectionCaptor.getValue();
        CustomTabsServiceConnection controllerConnection = controller;
        assertThat(connection, is(equalTo(controllerConnection)));
    }

    @Test
    public void shouldUnbindEvenIfNotBound() throws Exception {
        bindService(controller, false);
        connectBoundService();

        controller.unbindService();
        verify(context).unbindService(any(ServiceConnection.class));
    }

    @Test
    public void shouldBindAndLaunchUri() throws Exception {
        bindService(controller, true);
        connectBoundService();
        controller.launchUri(uri, false, mockThreadSwitcher, null);

        verify(context, timeout(MAX_TEST_WAIT_TIME_MS)).startActivity(launchIntentCaptor.capture());
        verify(mockThreadSwitcher).backgroundThread(any());
        Intent intent = launchIntentCaptor.getValue();
        assertThat(intent.getAction(), is(Intent.ACTION_VIEW));
        assertThat(intent.getPackage(), is(DEFAULT_BROWSER_PACKAGE));
        assertThat(intent.hasExtra(CustomTabsIntent.EXTRA_SESSION), is(true));
        assertThat(intent.hasExtra(CustomTabsIntent.EXTRA_TOOLBAR_COLOR), is(false));
        assertThat(intent.hasExtra(CustomTabsIntent.EXTRA_TITLE_VISIBILITY_STATE), is(true));
        assertThat(intent.getIntExtra(CustomTabsIntent.EXTRA_TITLE_VISIBILITY_STATE, CustomTabsIntent.NO_TITLE), is(CustomTabsIntent.NO_TITLE));
        assertThat(intent.getIntExtra(CustomTabsIntent.EXTRA_SHARE_STATE, CustomTabsIntent.SHARE_STATE_OFF), is(CustomTabsIntent.SHARE_STATE_OFF));
        assertThat(intent.getData(), is(uri));
        assertThat(intent, not(hasFlag(Intent.FLAG_ACTIVITY_NO_HISTORY)));
    }

    @Test
    public void shouldBindAndLaunchUriAsTwa() throws Exception {
        bindService(controller, true);
        controller.launchUri(uri, true, mockThreadSwitcher, null);
        connectBoundService();
        ArgumentCaptor<TrustedWebActivityIntentBuilder> trustedWebActivityIntentBuilderArgumentCaptor
                = ArgumentCaptor.forClass(TrustedWebActivityIntentBuilder.class);
        ArgumentCaptor<CustomTabsCallback> customTabsCallbackArgumentCaptor
                = ArgumentCaptor.forClass(CustomTabsCallback.class);
        ArgumentCaptor<SplashScreenStrategy> splashScreenStrategyArgumentCaptor = ArgumentCaptor.forClass(SplashScreenStrategy.class);
        ArgumentCaptor<Runnable> runnableArgumentCaptor = ArgumentCaptor.forClass(Runnable.class);
        ArgumentCaptor<TwaLauncher.FallbackStrategy> fallbackStrategyArgumentCaptor = ArgumentCaptor.forClass(TwaLauncher.FallbackStrategy.class);

        verify(twaLauncher, timeout(MAX_TEST_WAIT_TIME_MS)).launch(
                trustedWebActivityIntentBuilderArgumentCaptor.capture(),
                customTabsCallbackArgumentCaptor.capture(),
                splashScreenStrategyArgumentCaptor.capture(),
                runnableArgumentCaptor.capture(),
                fallbackStrategyArgumentCaptor.capture());

        verify(mockThreadSwitcher).backgroundThread(any());
        assertThat(trustedWebActivityIntentBuilderArgumentCaptor.getValue(), is(notNullValue()));
        assertThat(customTabsCallbackArgumentCaptor.getValue(), is(nullValue()));
        assertThat(splashScreenStrategyArgumentCaptor.getValue(), is(nullValue()));
        assertThat(runnableArgumentCaptor.getValue(), is(nullValue()));
        assertThat(fallbackStrategyArgumentCaptor.getValue(), is(TwaLauncher.CCT_FALLBACK_STRATEGY));
    }

    @Test
    public void shouldLaunchUriUsingFallbackWhenNoCompatibleBrowserIsAvailable() {
        BrowserPicker browserPicker = mock(BrowserPicker.class);
        when(browserPicker.getBestBrowserPackage(context.getPackageManager())).thenReturn(null);
        CustomTabsOptions ctOptions = CustomTabsOptions.newBuilder().withBrowserPicker(browserPicker).build();
        CustomTabsController controller = new CustomTabsController(context, ctOptions, twaLauncher, null);
        controller.launchUri(uri, false, mockThreadSwitcher, null);

        verify(context, timeout(MAX_TEST_WAIT_TIME_MS)).startActivity(launchIntentCaptor.capture());
        verify(mockThreadSwitcher).backgroundThread(any());
        Intent intent = launchIntentCaptor.getValue();
        assertThat(intent.getAction(), is(Intent.ACTION_VIEW));
        //A null package name would make the OS decide the best app to resolve the intent
        assertThat(intent.getPackage(), is(nullValue()));
        assertThat(intent.getData(), is(uri));
        assertThat(intent, not(hasFlag(Intent.FLAG_ACTIVITY_NO_HISTORY)));
    }

    @Test
    public void shouldBindAndLaunchUriWithCustomization() throws Exception {
        BrowserPicker browserPicker = mock(BrowserPicker.class);
        when(browserPicker.getBestBrowserPackage(context.getPackageManager())).thenReturn(DEFAULT_BROWSER_PACKAGE);
        CustomTabsOptions ctOptions = CustomTabsOptions.newBuilder()
                .showTitle(true)
                .withToolbarColor(android.R.color.black)
                .withBrowserPicker(browserPicker)
                .build();
        CustomTabsController controller = new CustomTabsController(context, ctOptions, twaLauncher, null);

        bindService(controller, true);
        connectBoundService();
        controller.launchUri(uri, false, mockThreadSwitcher, null);

        verify(context, timeout(MAX_TEST_WAIT_TIME_MS)).startActivity(launchIntentCaptor.capture());
        verify(mockThreadSwitcher).backgroundThread(any());
        Intent intent = launchIntentCaptor.getValue();
        assertThat(intent.getAction(), is(Intent.ACTION_VIEW));
        assertThat(intent.getPackage(), is(DEFAULT_BROWSER_PACKAGE));
        assertThat(intent.hasExtra(CustomTabsIntent.EXTRA_SESSION), is(true));
        assertThat(intent.hasExtra(CustomTabsIntent.EXTRA_TITLE_VISIBILITY_STATE), is(true));
        assertThat(intent.hasExtra(CustomTabsIntent.EXTRA_TOOLBAR_COLOR), is(true));
        assertThat(intent.getIntExtra(CustomTabsIntent.EXTRA_TITLE_VISIBILITY_STATE, CustomTabsIntent.NO_TITLE), is(CustomTabsIntent.SHOW_PAGE_TITLE));
        assertThat(intent.getIntExtra(CustomTabsIntent.EXTRA_TOOLBAR_COLOR, 0), is(Color.BLACK));
        assertThat(intent.getIntExtra(CustomTabsIntent.EXTRA_SHARE_STATE, CustomTabsIntent.SHARE_STATE_OFF), is(CustomTabsIntent.SHARE_STATE_OFF));
        assertThat(intent.getData(), is(uri));
        assertThat(intent, not(hasFlag(Intent.FLAG_ACTIVITY_NO_HISTORY)));
    }

    @Test
    public void shouldBindAndLaunchUriWithCustomizationTwa() throws Exception {
        BrowserPicker browserPicker = mock(BrowserPicker.class);
        when(browserPicker.getBestBrowserPackage(context.getPackageManager())).thenReturn(DEFAULT_BROWSER_PACKAGE);
        CustomTabsOptions ctOptions = CustomTabsOptions.newBuilder()
                .showTitle(true)
                .withToolbarColor(android.R.color.black)
                .withBrowserPicker(browserPicker)
                .build();
        CustomTabsController controller = new CustomTabsController(context, ctOptions, twaLauncher, null);

        bindService(controller, true);
        controller.launchUri(uri, true, mockThreadSwitcher, null);
        connectBoundService();


        ArgumentCaptor<TrustedWebActivityIntentBuilder> trustedWebActivityIntentBuilderArgumentCaptor
                = ArgumentCaptor.forClass(TrustedWebActivityIntentBuilder.class);
        ArgumentCaptor<CustomTabsCallback> customTabsCallbackArgumentCaptor
                = ArgumentCaptor.forClass(CustomTabsCallback.class);
        ArgumentCaptor<SplashScreenStrategy> splashScreenStrategyArgumentCaptor = ArgumentCaptor.forClass(SplashScreenStrategy.class);
        ArgumentCaptor<Runnable> runnableArgumentCaptor = ArgumentCaptor.forClass(Runnable.class);
        ArgumentCaptor<TwaLauncher.FallbackStrategy> fallbackStrategyArgumentCaptor = ArgumentCaptor.forClass(TwaLauncher.FallbackStrategy.class);

        verify(twaLauncher, timeout(MAX_TEST_WAIT_TIME_MS)).launch(
                trustedWebActivityIntentBuilderArgumentCaptor.capture(),
                customTabsCallbackArgumentCaptor.capture(),
                splashScreenStrategyArgumentCaptor.capture(),
                runnableArgumentCaptor.capture(),
                fallbackStrategyArgumentCaptor.capture());

        verify(mockThreadSwitcher).backgroundThread(any());
        assertThat(trustedWebActivityIntentBuilderArgumentCaptor.getValue(), is(notNullValue()));
        assertThat(customTabsCallbackArgumentCaptor.getValue(), is(nullValue()));
        assertThat(splashScreenStrategyArgumentCaptor.getValue(), is(nullValue()));
        assertThat(runnableArgumentCaptor.getValue(), is(nullValue()));
        assertThat(fallbackStrategyArgumentCaptor.getValue(), is(TwaLauncher.CCT_FALLBACK_STRATEGY));
    }

    @Test
    public void shouldFailToBindButLaunchUri() {
        bindService(controller, false);
        controller.launchUri(uri, false, mockThreadSwitcher, null);

        verify(context, timeout(MAX_TEST_WAIT_TIME_MS)).startActivity(launchIntentCaptor.capture());
        Intent intent = launchIntentCaptor.getValue();
        verify(mockThreadSwitcher).backgroundThread(any());
        assertThat(intent.getAction(), is(Intent.ACTION_VIEW));
        assertThat(intent.getData(), is(uri));
        assertThat(intent.hasExtra(CustomTabsIntent.EXTRA_SESSION), is(true));
        assertThat(intent, not(hasFlag(Intent.FLAG_ACTIVITY_NO_HISTORY)));
    }

    @Test
    public void shouldNotLaunchUriIfContextNoLongerValid() {
        bindService(controller, true);
        controller.clearContext();
        controller.launchUri(uri, false, mockThreadSwitcher, null);
        verify(mockThreadSwitcher, never()).backgroundThread(any());
        verify(context, never()).startActivity(any(Intent.class));
    }

    @Test
    public void shouldLaunchUriWithFallbackIfCustomTabIntentFails() {
        doThrow(ActivityNotFoundException.class)
                .doNothing()
                .when(context).startActivity(any(Intent.class));
        controller.launchUri(uri, false, mockThreadSwitcher, null);

        verify(context, timeout(MAX_TEST_WAIT_TIME_MS)).startActivity(launchIntentCaptor.capture());
        verify(mockThreadSwitcher).backgroundThread(any());
        List<Intent> intents = launchIntentCaptor.getAllValues();

        Intent customTabIntent = intents.get(0);
        assertThat(customTabIntent.getAction(), is(Intent.ACTION_VIEW));
        //A null package name would make the OS decide the best app to resolve the intent
        assertThat(customTabIntent.getPackage(), is(nullValue()));
        assertThat(customTabIntent.getData(), is(uri));
        assertThat(customTabIntent, not(hasFlag(Intent.FLAG_ACTIVITY_NO_HISTORY)));
        assertThat(customTabIntent.hasExtra(CustomTabsIntent.EXTRA_SESSION), is(true));
        assertThat(customTabIntent.hasExtra(CustomTabsIntent.EXTRA_TITLE_VISIBILITY_STATE), is(true));
        assertThat(customTabIntent.hasExtra(CustomTabsIntent.EXTRA_TOOLBAR_COLOR), is(false));
        assertThat(customTabIntent.getIntExtra(CustomTabsIntent.EXTRA_TITLE_VISIBILITY_STATE, CustomTabsIntent.NO_TITLE), is(CustomTabsIntent.NO_TITLE));
        assertThat(customTabIntent.getIntExtra(CustomTabsIntent.EXTRA_SHARE_STATE, CustomTabsIntent.SHARE_STATE_OFF), is(CustomTabsIntent.SHARE_STATE_OFF));
    }

    @Test
    public void shouldThrowExceptionIfFailedToLaunchBecauseOfException() {
        Exception e = new SecurityException();
        doThrow(e)
                .when(context).startActivity(any(Intent.class));
        controller.launchUri(uri, false, mockThreadSwitcher, (ex) -> {
            assertThat(ex, isA(AuthenticationException.class));
            assertThat(ex.getCause(), equalTo(e));
            assertThat(ex.getCode(), is("a0.browser_not_available"));
            assertThat(ex.getDescription(), is("Error launching browser for authentication"));
            verify(mockThreadSwitcher).mainThread(any());
            verify(mockThreadSwitcher).backgroundThread(any());
        });
    }

    // --- Auth Tab ---

    @Test
    public void shouldLaunchAsAuthTabWhenSupportedByBrowser() throws Exception {
        customTabsClientMock = Mockito.mockStatic(CustomTabsClient.class);
        customTabsClientMock.when(() ->
                CustomTabsClient.isAuthTabSupported(any(), eq(DEFAULT_BROWSER_PACKAGE))
        ).thenReturn(true);

        @SuppressWarnings("unchecked")
        ActivityResultLauncher<Intent> mockAuthTabLauncher = mock(ActivityResultLauncher.class);

        BrowserPicker browserPicker = mock(BrowserPicker.class);
        when(browserPicker.getBestBrowserPackage(context.getPackageManager())).thenReturn(DEFAULT_BROWSER_PACKAGE);
        CustomTabsOptions ctOptions = CustomTabsOptions.newBuilder()
                .withBrowserPicker(browserPicker)
                .withAuthTab()
                .build();

        CustomTabsController authTabController =
                new CustomTabsController(context, ctOptions, twaLauncher, mockAuthTabLauncher);

        Uri authorizeUri = Uri.parse(AUTH_URL_WITH_REDIRECT);
        authTabController.launchUri(authorizeUri, false, mockThreadSwitcher, null);

        verify(mockAuthTabLauncher, timeout(MAX_TEST_WAIT_TIME_MS)).launch(any(Intent.class));
        verify(context, never()).startActivity(any(Intent.class));
    }

    @Test
    public void shouldLaunchAsAuthTabUsingReturnToWhenRedirectUriIsAbsent() throws Exception {
        customTabsClientMock = Mockito.mockStatic(CustomTabsClient.class);
        customTabsClientMock.when(() ->
                CustomTabsClient.isAuthTabSupported(any(), eq(DEFAULT_BROWSER_PACKAGE))
        ).thenReturn(true);

        @SuppressWarnings("unchecked")
        ActivityResultLauncher<Intent> mockAuthTabLauncher = mock(ActivityResultLauncher.class);

        BrowserPicker browserPicker = mock(BrowserPicker.class);
        when(browserPicker.getBestBrowserPackage(context.getPackageManager())).thenReturn(DEFAULT_BROWSER_PACKAGE);
        CustomTabsOptions ctOptions = CustomTabsOptions.newBuilder()
                .withBrowserPicker(browserPicker)
                .withAuthTab()
                .build();

        CustomTabsController authTabController =
                new CustomTabsController(context, ctOptions, twaLauncher, mockAuthTabLauncher);

        Uri logoutUri = Uri.parse("https://example.auth0.com/v2/logout?returnTo=myapp%3A%2F%2Fcallback");
        authTabController.launchUri(logoutUri, false, mockThreadSwitcher, null);

        verify(mockAuthTabLauncher, timeout(MAX_TEST_WAIT_TIME_MS)).launch(any(Intent.class));
        verify(context, never()).startActivity(any(Intent.class));
    }

    @Test
    public void shouldFallbackToCustomTabWhenAuthTabNotSupportedByBrowser() {
        customTabsClientMock = Mockito.mockStatic(CustomTabsClient.class);
        customTabsClientMock.when(() ->
                CustomTabsClient.isAuthTabSupported(any(), eq(DEFAULT_BROWSER_PACKAGE))
        ).thenReturn(false);

        @SuppressWarnings("unchecked")
        ActivityResultLauncher<Intent> mockAuthTabLauncher = mock(ActivityResultLauncher.class);

        BrowserPicker browserPicker = mock(BrowserPicker.class);
        when(browserPicker.getBestBrowserPackage(context.getPackageManager())).thenReturn(DEFAULT_BROWSER_PACKAGE);
        CustomTabsOptions ctOptions = CustomTabsOptions.newBuilder()
                .withBrowserPicker(browserPicker)
                .withAuthTab()
                .build();

        CustomTabsController authTabController =
                new CustomTabsController(context, ctOptions, twaLauncher, mockAuthTabLauncher);
        doReturn(false).when(context).bindService(any(), any(), anyInt());

        Uri authorizeUri = Uri.parse(AUTH_URL_WITH_REDIRECT);
        authTabController.launchUri(authorizeUri, false, mockThreadSwitcher, null);

        verify(context, timeout(MAX_TEST_WAIT_TIME_MS)).startActivity(launchIntentCaptor.capture());
        verify(mockAuthTabLauncher, never()).launch(any(Intent.class));
    }

    @Test
    public void shouldFallbackToCustomTabWhenNoPreferredBrowserForAuthTab() {
        @SuppressWarnings("unchecked")
        ActivityResultLauncher<Intent> mockAuthTabLauncher = mock(ActivityResultLauncher.class);

        BrowserPicker browserPicker = mock(BrowserPicker.class);
        when(browserPicker.getBestBrowserPackage(context.getPackageManager())).thenReturn(null);
        CustomTabsOptions ctOptions = CustomTabsOptions.newBuilder()
                .withBrowserPicker(browserPicker)
                .withAuthTab()
                .build();

        CustomTabsController authTabController =
                new CustomTabsController(context, ctOptions, twaLauncher, mockAuthTabLauncher);

        Uri authorizeUri = Uri.parse(AUTH_URL_WITH_REDIRECT);
        authTabController.launchUri(authorizeUri, false, mockThreadSwitcher, null);

        verify(context, timeout(MAX_TEST_WAIT_TIME_MS)).startActivity(launchIntentCaptor.capture());
        verify(mockAuthTabLauncher, never()).launch(any(Intent.class));
    }

    @Test
    public void shouldFallbackToCustomTabWhenAuthTabLauncherIsNull() {
        customTabsClientMock = Mockito.mockStatic(CustomTabsClient.class);
        customTabsClientMock.when(() ->
                CustomTabsClient.isAuthTabSupported(any(), eq(DEFAULT_BROWSER_PACKAGE))
        ).thenReturn(true);

        BrowserPicker browserPicker = mock(BrowserPicker.class);
        when(browserPicker.getBestBrowserPackage(context.getPackageManager())).thenReturn(DEFAULT_BROWSER_PACKAGE);
        CustomTabsOptions ctOptions = CustomTabsOptions.newBuilder()
                .withBrowserPicker(browserPicker)
                .withAuthTab()
                .build();

        // Pass null authTabLauncher — simulates launcher not being registered
        CustomTabsController authTabController =
                new CustomTabsController(context, ctOptions, twaLauncher, null);
        doReturn(false).when(context).bindService(any(), any(), anyInt());

        Uri authorizeUri = Uri.parse(AUTH_URL_WITH_REDIRECT);
        authTabController.launchUri(authorizeUri, false, mockThreadSwitcher, null);

        verify(context, timeout(MAX_TEST_WAIT_TIME_MS)).startActivity(launchIntentCaptor.capture());
    }

    @Test
    public void shouldReturnErrorWhenRedirectUriIsMissing() {
        customTabsClientMock = Mockito.mockStatic(CustomTabsClient.class);
        customTabsClientMock.when(() ->
                CustomTabsClient.isAuthTabSupported(any(), eq(DEFAULT_BROWSER_PACKAGE))
        ).thenReturn(true);

        @SuppressWarnings("unchecked")
        ActivityResultLauncher<Intent> mockAuthTabLauncher = mock(ActivityResultLauncher.class);

        BrowserPicker browserPicker = mock(BrowserPicker.class);
        when(browserPicker.getBestBrowserPackage(context.getPackageManager())).thenReturn(DEFAULT_BROWSER_PACKAGE);
        CustomTabsOptions ctOptions = CustomTabsOptions.newBuilder()
                .withBrowserPicker(browserPicker)
                .withAuthTab()
                .build();

        CustomTabsController authTabController =
                new CustomTabsController(context, ctOptions, twaLauncher, mockAuthTabLauncher);

        // No redirect_uri query parameter at all
        Uri authorizeUri = Uri.parse("https://example.auth0.com/authorize?response_type=code");
        AtomicReference<AuthenticationException> capturedException = new AtomicReference<>();
        authTabController.launchUri(authorizeUri, false, mockThreadSwitcher, capturedException::set);

        verify(mockThreadSwitcher, timeout(MAX_TEST_WAIT_TIME_MS)).mainThread(any());
        assertThat(capturedException.get(), is(notNullValue()));
        assertThat(capturedException.get().getCode(), is("a0.invalid_authorize_url"));
        assertThat(capturedException.get().getDescription(), is("Could not determine redirect URI from authorize URL"));
        verify(context, never()).startActivity(any(Intent.class));
        verify(mockAuthTabLauncher, never()).launch(any(Intent.class));
    }

    @Test
    public void shouldReturnErrorWhenRedirectUriHasNoScheme() {
        customTabsClientMock = Mockito.mockStatic(CustomTabsClient.class);
        customTabsClientMock.when(() ->
                CustomTabsClient.isAuthTabSupported(any(), eq(DEFAULT_BROWSER_PACKAGE))
        ).thenReturn(true);

        @SuppressWarnings("unchecked")
        ActivityResultLauncher<Intent> mockAuthTabLauncher = mock(ActivityResultLauncher.class);

        BrowserPicker browserPicker = mock(BrowserPicker.class);
        when(browserPicker.getBestBrowserPackage(context.getPackageManager())).thenReturn(DEFAULT_BROWSER_PACKAGE);
        CustomTabsOptions ctOptions = CustomTabsOptions.newBuilder()
                .withBrowserPicker(browserPicker)
                .withAuthTab()
                .build();

        CustomTabsController authTabController =
                new CustomTabsController(context, ctOptions, twaLauncher, mockAuthTabLauncher);

        // redirect_uri query param present but has no scheme — Uri.parse("callback").getScheme() == null
        Uri authorizeUri = Uri.parse("https://example.auth0.com/authorize?redirect_uri=callback");
        AtomicReference<AuthenticationException> capturedException = new AtomicReference<>();
        authTabController.launchUri(authorizeUri, false, mockThreadSwitcher, capturedException::set);

        verify(mockThreadSwitcher, timeout(MAX_TEST_WAIT_TIME_MS)).mainThread(any());
        assertThat(capturedException.get(), is(notNullValue()));
        assertThat(capturedException.get().getCode(), is("a0.invalid_authorize_url"));
        assertThat(capturedException.get().getDescription(), is("Could not determine scheme from redirect URI: callback"));
        verify(context, never()).startActivity(any(Intent.class));
        verify(mockAuthTabLauncher, never()).launch(any(Intent.class));
    }

    @Test
    public void shouldLaunchAuthTabWithHttpsHostAndPathForHttpsRedirectUri() {
        Intent intent = launchAuthTabAndCaptureIntent(
                "https://example.auth0.com/authorize?redirect_uri=https%3A%2F%2Fexample.auth0.com%2Fandroid%2Fcom.example%2Fcallback");

        assertThat(intent.getStringExtra(AuthTabIntent.EXTRA_HTTPS_REDIRECT_HOST), is("example.auth0.com"));
        assertThat(intent.getStringExtra(AuthTabIntent.EXTRA_HTTPS_REDIRECT_PATH), is("/android/com.example/callback"));
        assertThat(intent.hasExtra(AuthTabIntent.EXTRA_REDIRECT_SCHEME), is(false));
    }

    @Test
    public void shouldLaunchAuthTabWithHttpsHostAndPathForHttpsReturnTo() {
        Intent intent = launchAuthTabAndCaptureIntent(
                "https://example.auth0.com/v2/logout?returnTo=https%3A%2F%2Fexample.auth0.com%2Fandroid%2Fcom.example%2Fcallback");

        assertThat(intent.getStringExtra(AuthTabIntent.EXTRA_HTTPS_REDIRECT_HOST), is("example.auth0.com"));
        assertThat(intent.getStringExtra(AuthTabIntent.EXTRA_HTTPS_REDIRECT_PATH), is("/android/com.example/callback"));
        assertThat(intent.hasExtra(AuthTabIntent.EXTRA_REDIRECT_SCHEME), is(false));
    }

    @Test
    public void shouldTreatUppercaseHttpsSchemeAsHttpsRedirect() {
        Intent intent = launchAuthTabAndCaptureIntent(
                "https://example.auth0.com/authorize?redirect_uri=HTTPS%3A%2F%2Fexample.auth0.com%2Fcallback");

        assertThat(intent.getStringExtra(AuthTabIntent.EXTRA_HTTPS_REDIRECT_HOST), is("example.auth0.com"));
        assertThat(intent.getStringExtra(AuthTabIntent.EXTRA_HTTPS_REDIRECT_PATH), is("/callback"));
        assertThat(intent.hasExtra(AuthTabIntent.EXTRA_REDIRECT_SCHEME), is(false));
    }

    @Test
    public void shouldDefaultToRootPathWhenHttpsRedirectHasNoPath() {
        Intent intent = launchAuthTabAndCaptureIntent(
                "https://example.auth0.com/v2/logout?returnTo=https%3A%2F%2Fmyapp.example.com");

        assertThat(intent.getStringExtra(AuthTabIntent.EXTRA_HTTPS_REDIRECT_HOST), is("myapp.example.com"));
        assertThat(intent.getStringExtra(AuthTabIntent.EXTRA_HTTPS_REDIRECT_PATH), is("/"));
    }

    @Test
    public void shouldLaunchAuthTabWithSchemeForCustomSchemeRedirectUri() {
        Intent intent = launchAuthTabAndCaptureIntent(AUTH_URL_WITH_REDIRECT);

        assertThat(intent.getStringExtra(AuthTabIntent.EXTRA_REDIRECT_SCHEME), is("myapp"));
        assertThat(intent.hasExtra(AuthTabIntent.EXTRA_HTTPS_REDIRECT_HOST), is(false));
        assertThat(intent.hasExtra(AuthTabIntent.EXTRA_HTTPS_REDIRECT_PATH), is(false));
    }

    @Test
    public void shouldReturnErrorWhenHttpsRedirectUriHasNoHost() {
        customTabsClientMock = Mockito.mockStatic(CustomTabsClient.class);
        customTabsClientMock.when(() ->
                CustomTabsClient.isAuthTabSupported(any(), eq(DEFAULT_BROWSER_PACKAGE))
        ).thenReturn(true);

        @SuppressWarnings("unchecked")
        ActivityResultLauncher<Intent> mockAuthTabLauncher = mock(ActivityResultLauncher.class);
        CustomTabsController authTabController = newAuthTabController(mockAuthTabLauncher);

        Uri authorizeUri = Uri.parse("https://example.auth0.com/authorize?redirect_uri=https%3A%2F%2F%2Fcallback");
        AtomicReference<AuthenticationException> capturedException = new AtomicReference<>();
        authTabController.launchUri(authorizeUri, false, mockThreadSwitcher, capturedException::set);

        verify(mockThreadSwitcher, timeout(MAX_TEST_WAIT_TIME_MS)).mainThread(any());
        assertThat(capturedException.get(), is(notNullValue()));
        assertThat(capturedException.get().getCode(), is("a0.invalid_authorize_url"));
        assertThat(capturedException.get().getDescription(), is("Could not determine host from redirect URI: https:///callback"));
        verify(context, never()).startActivity(any(Intent.class));
        verify(mockAuthTabLauncher, never()).launch(any(Intent.class));
    }

    //Helper Methods

    private CustomTabsController newAuthTabController(ActivityResultLauncher<Intent> authTabLauncher) {
        BrowserPicker browserPicker = mock(BrowserPicker.class);
        when(browserPicker.getBestBrowserPackage(context.getPackageManager())).thenReturn(DEFAULT_BROWSER_PACKAGE);
        CustomTabsOptions ctOptions = CustomTabsOptions.newBuilder()
                .withBrowserPicker(browserPicker)
                .withAuthTab()
                .build();
        return new CustomTabsController(context, ctOptions, twaLauncher, authTabLauncher);
    }

    private Intent launchAuthTabAndCaptureIntent(String url) {
        customTabsClientMock = Mockito.mockStatic(CustomTabsClient.class);
        customTabsClientMock.when(() ->
                CustomTabsClient.isAuthTabSupported(any(), eq(DEFAULT_BROWSER_PACKAGE))
        ).thenReturn(true);

        @SuppressWarnings("unchecked")
        ActivityResultLauncher<Intent> mockAuthTabLauncher = mock(ActivityResultLauncher.class);
        CustomTabsController authTabController = newAuthTabController(mockAuthTabLauncher);

        authTabController.launchUri(Uri.parse(url), false, mockThreadSwitcher, null);

        ArgumentCaptor<Intent> captor = ArgumentCaptor.forClass(Intent.class);
        verify(mockAuthTabLauncher, timeout(MAX_TEST_WAIT_TIME_MS)).launch(captor.capture());
        verify(context, never()).startActivity(any(Intent.class));
        return captor.getValue();
    }

    @SuppressWarnings("WrongConstant")
    private void bindService(CustomTabsController controller, boolean willSucceed) {
        doReturn(willSucceed).when(context).bindService(
                serviceIntentCaptor.capture(),
                serviceConnectionCaptor.capture(),
                anyInt());
        controller.bindService();
        Intent intent = serviceIntentCaptor.getValue();
        assertThat(intent.getPackage(), is(DEFAULT_BROWSER_PACKAGE));
    }

    private void connectBoundService() throws Exception {
        final ComponentName componentName = new ComponentName(DEFAULT_BROWSER_PACKAGE, DEFAULT_BROWSER_PACKAGE + ".CustomTabsService");

        CustomTabsSession session = mock(CustomTabsSession.class, withSettings()
                .strictness(Strictness.LENIENT)
                .defaultAnswer((Answer<Object>) invocation -> {
                    if ("getComponentName".equals(invocation.getMethod().getName())) {
                        return componentName;
                    }
                    return null;
                }));

        when(customTabsClient.newSession(eq(null))).thenReturn(session);
        CustomTabsServiceConnection conn = serviceConnectionCaptor.getValue();
        conn.onCustomTabsServiceConnected(componentName, customTabsClient);
        verify(customTabsClient).newSession(eq(null));
        verify(customTabsClient).warmup(eq(0L));
    }
}