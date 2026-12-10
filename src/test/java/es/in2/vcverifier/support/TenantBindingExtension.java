package es.in2.vcverifier.support;

import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.InvocationInterceptor;
import org.junit.jupiter.api.extension.ReflectiveInvocationContext;
import org.junit.platform.commons.support.AnnotationSupport;

import java.lang.reflect.Method;
import java.util.Optional;

/** Binds the tenant of {@link WithTenant} around the test method and its lifecycle methods. */
public class TenantBindingExtension implements InvocationInterceptor {

    @Override
    public void interceptTestMethod(Invocation<Void> invocation, ReflectiveInvocationContext<Method> invocationContext,
                                    ExtensionContext extensionContext) throws Throwable {
        proceedInTenant(invocation, extensionContext);
    }

    @Override
    public void interceptTestTemplateMethod(Invocation<Void> invocation,
                                            ReflectiveInvocationContext<Method> invocationContext,
                                            ExtensionContext extensionContext) throws Throwable {
        proceedInTenant(invocation, extensionContext);
    }

    @Override
    public void interceptBeforeEachMethod(Invocation<Void> invocation,
                                          ReflectiveInvocationContext<Method> invocationContext,
                                          ExtensionContext extensionContext) throws Throwable {
        proceedInTenant(invocation, extensionContext);
    }

    @Override
    public void interceptAfterEachMethod(Invocation<Void> invocation,
                                         ReflectiveInvocationContext<Method> invocationContext,
                                         ExtensionContext extensionContext) throws Throwable {
        proceedInTenant(invocation, extensionContext);
    }

    private static void proceedInTenant(Invocation<Void> invocation, ExtensionContext context) throws Throwable {
        String tenant = tenantOf(context);
        TenancyTestDatabase.inTenant(tenant, () -> {
            try {
                invocation.proceed();
            } catch (Exception | Error e) {
                throw e;
            } catch (Throwable t) {
                throw new IllegalStateException(t);
            }
        });
    }

    /** The method annotation, else the one of its class or of an enclosing class ({@code @Nested}). */
    private static String tenantOf(ExtensionContext context) {
        Optional<WithTenant> onMethod = context.getTestMethod()
                .flatMap(method -> AnnotationSupport.findAnnotation(method, WithTenant.class));
        if (onMethod.isPresent()) {
            return onMethod.get().value();
        }
        for (Class<?> type = context.getRequiredTestClass(); type != null; type = type.getEnclosingClass()) {
            Optional<WithTenant> onClass = AnnotationSupport.findAnnotation(type, WithTenant.class);
            if (onClass.isPresent()) {
                return onClass.get().value();
            }
        }
        throw new IllegalStateException("@WithTenant is missing");
    }
}
