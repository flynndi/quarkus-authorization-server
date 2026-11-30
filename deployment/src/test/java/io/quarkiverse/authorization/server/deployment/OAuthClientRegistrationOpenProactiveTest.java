package io.quarkiverse.authorization.server.deployment;

import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkus.test.QuarkusExtensionTest;

class OAuthClientRegistrationOpenProactiveTest extends OAuthClientRegistrationOpenTestSupport {
    @RegisterExtension
    static final QuarkusExtensionTest unitTest = OAuthClientRegistrationOpenTestSupport.application(true);
}
