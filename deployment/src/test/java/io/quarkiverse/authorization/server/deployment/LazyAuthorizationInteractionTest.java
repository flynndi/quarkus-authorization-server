package io.quarkiverse.authorization.server.deployment;

import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkus.test.QuarkusExtensionTest;

class LazyAuthorizationInteractionTest extends AbstractAuthorizationInteractionTest {
    @RegisterExtension
    static final QuarkusExtensionTest unitTest = new QuarkusExtensionTest()
            .withApplicationRoot(jar -> AuthorizationInteractionTestSupport.application(jar, false));
}
