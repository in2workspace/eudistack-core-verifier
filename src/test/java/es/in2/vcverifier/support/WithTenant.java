package es.in2.vcverifier.support;

import org.junit.jupiter.api.extension.ExtendWith;

import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Runs each test method (and its {@code @BeforeEach}/{@code @AfterEach}) with the tenant bound in
 * {@code TenantContext}, as the SDK tenant filter binds it for a request (EUD-386). For the tests that call the
 * workflows or the repository directly, or MockMvc without filters. A method annotation overrides the class one.
 */
@Target({ElementType.TYPE, ElementType.METHOD})
@Retention(RetentionPolicy.RUNTIME)
@Inherited
@ExtendWith(TenantBindingExtension.class)
public @interface WithTenant {

    String value();
}
