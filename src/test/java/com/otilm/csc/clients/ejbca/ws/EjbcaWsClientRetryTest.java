package com.otilm.csc.clients.ejbca.ws;

import com.github.tomakehurst.wiremock.http.Fault;
import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import com.otilm.csc.common.errorhandling.ErrorResultRetryException;
import com.otilm.csc.common.errorhandling.ResultRetryListener;
import org.apache.hc.client5.http.classic.HttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.oxm.jaxb.Jaxb2Marshaller;
import org.springframework.retry.annotation.EnableRetry;
import org.springframework.ws.transport.http.HttpComponents5ClientFactory;
import org.springframework.ws.transport.http.SimpleHttpComponents5MessageSender;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.exactly;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.verify;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/**
 * Covers {@code csc.retry.maxAttempts} reaching the SOAP client, whose transport failures arrive
 * as {@code WebServiceIOException} rather than {@code ResourceAccessException}. A retried
 * certificate operation can leave EJBCA holding an end entity or a certificate the caller never
 * learns about, which is why the attempt count is configurable.
 */
@WireMockTest
class EjbcaWsClientRetryTest {

    private static final String WEB_SERVICE_PATH = "/ejbcaws/ejbcaws";

    @Test
    void makesThreeAttemptsByDefault(WireMockRuntimeInfo wireMock) {
        stubFor(post(urlEqualTo(WEB_SERVICE_PATH)).willReturn(aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER)));

        runnerFor(wireMock).run(context -> {
            Throwable thrown = catchThrowable(() -> checkRevocationStatus(context.getBean(EjbcaWsClient.class)));

            assertThat(thrown).isInstanceOf(ErrorResultRetryException.class);
            verify(exactly(3), postRequestedFor(urlEqualTo(WEB_SERVICE_PATH)));
        });
    }

    @Test
    void makesASingleAttemptWhenMaxAttemptsIsOne(WireMockRuntimeInfo wireMock) {
        stubFor(post(urlEqualTo(WEB_SERVICE_PATH)).willReturn(aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER)));

        runnerFor(wireMock).withPropertyValues("csc.retry.maxAttempts=1").run(context -> {
            Throwable thrown = catchThrowable(() -> checkRevocationStatus(context.getBean(EjbcaWsClient.class)));

            assertThat(thrown).isInstanceOf(ErrorResultRetryException.class);
            verify(exactly(1), postRequestedFor(urlEqualTo(WEB_SERVICE_PATH)));
        });
    }

    private static void checkRevocationStatus(EjbcaWsClient client) {
        client.checkRevocationStatus("CN=Test CA,O=Test,C=CZ", "0123456789ABCDEF");
    }

    private static ApplicationContextRunner runnerFor(WireMockRuntimeInfo wireMock) {
        return new ApplicationContextRunner()
                .withUserConfiguration(RetryTestContext.class)
                .withPropertyValues("test.ejbca.url=" + wireMock.getHttpBaseUrl());
    }

    @Configuration
    @EnableRetry
    static class RetryTestContext {

        @Bean
        ResultRetryListener resultRetryListener() {
            return new ResultRetryListener();
        }

        @Bean
        Jaxb2Marshaller ejbcaWsMarshaller() {
            Jaxb2Marshaller marshaller = new Jaxb2Marshaller();
            marshaller.setContextPath("com.otilm.csc.clients.ejbca.ws.dto");
            return marshaller;
        }

        @Bean
        EjbcaWsClient ejbcaWsClient(Jaxb2Marshaller marshaller, @Value("${test.ejbca.url}") String ejbcaUrl) {
            EjbcaWsClient client = new EjbcaWsClient(ejbcaUrl);
            client.setMessageSender(new SimpleHttpComponents5MessageSender(soapHttpClient()));
            client.setMarshaller(marshaller);
            client.setUnmarshaller(marshaller);
            return client;
        }

        private static HttpClient soapHttpClient() {
            return HttpClients.custom()
                    .addRequestInterceptorFirst(new HttpComponents5ClientFactory.RemoveSoapHeadersInterceptor())
                    .build();
        }
    }
}
