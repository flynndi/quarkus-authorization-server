package io.quarkiverse.authorization.server.deployment;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkus.test.QuarkusExtensionTest;

class OidcLogoutCookieDomainTest {
    @RegisterExtension
    static final QuarkusExtensionTest unitTest = new QuarkusExtensionTest()
            .withApplicationRoot(OidcLogoutTestSupport::application)
            .overrideConfigKey("quarkus.http.auth.form.cookie-domain", "example.com");

    @Test
    void logoutExpiresDomainCookiesEvenWhenAuthenticationRenewsThem() throws Exception {
        OidcLogoutTestSupport.assertLogoutExpiresCookies(true);
    }
}
