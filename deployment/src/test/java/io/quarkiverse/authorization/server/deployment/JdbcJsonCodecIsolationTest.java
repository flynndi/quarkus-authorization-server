package io.quarkiverse.authorization.server.deployment;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkiverse.authorization.server.jdbc.JdbcJsonCodec;
import io.quarkiverse.authorization.server.settings.TokenSettings;
import io.quarkus.jackson.JsonMapperBuilderCustomizer;
import io.quarkus.security.runtime.QuarkusPrincipal;
import io.quarkus.security.runtime.QuarkusSecurityIdentity;
import io.quarkus.test.QuarkusExtensionTest;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.PropertyNamingStrategies;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.ValueSerializer;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.module.SimpleModule;

class JdbcJsonCodecIsolationTest {

    @RegisterExtension
    static final QuarkusExtensionTest unitTest = new QuarkusExtensionTest()
            .withApplicationRoot(jar -> jar.addClasses(ApplicationJson.class, ApplicationLongSerializer.class));

    @Inject
    ObjectMapper applicationMapper;

    @Inject
    JdbcJsonCodec codec;

    @Test
    void storageIgnoresApplicationCustomizersAndDoesNotModifyApplicationMapper() throws Exception {
        Map<String, Object> values = Map.of("counter", 123L);
        assertTrue(this.applicationMapper.writeValueAsString(values).contains("application-value"));
        String stored = this.codec.writeAuthorizationAttributes("alice", values);
        assertFalse(stored.contains("application-value"));
        assertEquals(values, this.codec.readAuthorizationAttributes("alice", stored));
        assertTrue(this.codec.writeTokenSettings(TokenSettings.builder().build()).contains("accessTokenTimeToLive"));
        assertFalse(this.applicationMapper.writeValueAsString(values).contains("@class"));
        assertNull(this.applicationMapper.deserializationConfig().findMixInClassFor(QuarkusSecurityIdentity.class));
        assertNull(this.applicationMapper.deserializationConfig().findMixInClassFor(QuarkusPrincipal.class));
        assertNull(this.applicationMapper.deserializationConfig().getDefaultTyper(null));
    }

    @Singleton
    public static class ApplicationJson implements JsonMapperBuilderCustomizer {
        @Override
        public void customize(JsonMapper.Builder builder) {
            builder.propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE);
            SimpleModule module = new SimpleModule();
            module.addSerializer(Long.class, new ApplicationLongSerializer());
            builder.addModule(module);
        }
    }

    public static class ApplicationLongSerializer extends ValueSerializer<Long> {
        @Override
        public void serialize(Long value, JsonGenerator generator, SerializationContext context) {
            generator.writeString("application-value");
        }
    }
}
