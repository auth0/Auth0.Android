package com.auth0.android.myaccount.consent;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;

import android.content.Context;

import androidx.fragment.app.FragmentActivity;

import com.auth0.android.Auth0;
import com.auth0.android.myaccount.MyAccountAPIClient;
import com.auth0.android.myaccount.MyAccountException;
import com.auth0.android.request.Request;
import com.auth0.android.result.Consent;
import com.auth0.android.result.ConsentDecision;
import com.auth0.android.result.ConsentSigningKeyInfo;
import com.auth0.android.result.RegisteredConsentSigningKey;

import org.junit.Test;

import java.util.Date;
import java.util.List;

/**
 * Checks that the consent API is usable from Java: static factories, overloads and constants.
 */
public class ConsentJavaInteropTest {

    @Test
    public void promptOptionsHaveJavaOverloads() {
        ConsentPromptOptions defaults = new ConsentPromptOptions();
        ConsentPromptOptions custom = new ConsentPromptOptions("Approve", "Sub", "Desc", "No");

        assertThat(defaults.getTitle(), is("Confirm your approval"));
        assertThat(defaults.getSubtitle(), nullValue());
        assertThat(custom.getNegativeButtonText(), is("No"));
        assertThat(ConsentSigningException.USER_CANCELLED.equals(ConsentSigningException.USER_CANCELLED), is(true));
        assertThat(ConsentSigningException.USER_CANCELLED.equals(ConsentSigningException.LOCKED_OUT), is(false));
        assertThat(ConsentSigningException.SDK_NOT_INITIALIZED.equals(ConsentSigningException.SIGNING_FAILED), is(false));
    }

    // Compile-time check only; not executed.
    @SuppressWarnings("unused")
    private void javaCallSites(MyAccountAPIClient client, Context context, FragmentActivity activity,
                               Consent consent, ConsentSigner signer) {
        Auth0 auth0 = Auth0.getInstance(context);
        Auth0.getInstance(context, "client", "domain");
        Auth0.getInstance(context, "client", "domain", null);
        ConsentSigningKey key = ConsentSigningKey.generate("bio", ConsentSigningProtection.BIOMETRIC);
        ConsentSigningKey.generate("dev", ConsentSigningProtection.NONE, true);
        ConsentSigningKey loaded = ConsentSigningKey.load("bio");
        ConsentSigningKey.delete("bio");

        Request<List<Consent>, MyAccountException> list = client.getConsents();
        Request<Consent, MyAccountException> one = client.getConsent("cns_1");
        Request<ConsentDecision, MyAccountException> a1 = client.approveConsent(consent, key, activity);
        Request<ConsentDecision, MyAccountException> a2 = client.approveConsent(consent, key, activity, "cr");
        Request<ConsentDecision, MyAccountException> a3 =
                client.approveConsent(consent, key, activity, "cr", new ConsentPromptOptions("Approve"));
        Request<ConsentDecision, MyAccountException> a4 = client.approveConsent(consent, signer);
        Request<ConsentDecision, MyAccountException> a5 = client.approveConsent(consent, signer, "cr");
        Request<ConsentDecision, MyAccountException> a6 = client.approveConsent(consent);
        Request<ConsentDecision, MyAccountException> d1 = client.denyConsent("cns_1");
        Request<ConsentDecision, MyAccountException> d2 = client.denyConsent("cns_1", "cr");
        Request<RegisteredConsentSigningKey, MyAccountException> r1 = client.registerConsentSigningKey(key, "Pixel");
        Request<RegisteredConsentSigningKey, MyAccountException> r2 =
                client.registerConsentSigningKey(key, "Pixel", new Date());
        Request<List<ConsentSigningKeyInfo>, MyAccountException> keys = client.getConsentSigningKeys();
        Request<ConsentSigningKeyInfo, MyAccountException> k = client.getConsentSigningKey("csk_1");
        Request<Void, MyAccountException> del = client.deleteConsentSigningKey("csk_1");

        ConsentSigningException error = new MyAccountException("x").getConsentSigningError();
        String kid = key.getKid();
        boolean hardware = key.isHardwareBacked();
    }
}
