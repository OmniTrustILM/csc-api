package com.otilm.csc.clients.signserver.rest;

import com.github.tomakehurst.wiremock.http.Fault;
import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import com.otilm.csc.common.errorhandling.ErrorResultRetryException;
import com.otilm.csc.common.errorhandling.ResultRetryListener;
import com.otilm.csc.configuration.SignApiAuthorization;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.HttpComponentsClientHttpRequestFactory;
import org.springframework.retry.annotation.EnableRetry;

import java.util.Map;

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
 * Covers {@code csc.retry.maxAttempts} reaching the {@code maxAttemptsExpression} of the client
 * retry annotations. A caller that cannot tolerate an operation running twice after a timeout
 * sets the property to 1; without it the default of three attempts stands.
 *
 * <p>The retry is applied by the Spring Retry proxy, so the client is exercised through an
 * application context rather than constructed directly. A connection reset is the transport
 * failure the client translates into a retryable error, and the stub counts what reaches it.
 */
@WireMockTest
class SignserverRestClientRetryTest {

    private static final String PROCESS_PATH = "/signserver/rest/v1/workers/TestSigner/process";

    @Test
    void makesThreeAttemptsByDefault(WireMockRuntimeInfo wireMock) {
        stubFor(post(urlEqualTo(PROCESS_PATH)).willReturn(aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER)));

        runnerFor(wireMock).run(context -> {
            Throwable thrown = catchThrowable(() -> process(context.getBean(SignserverRestClient.class)));

            assertThat(thrown).isInstanceOf(ErrorResultRetryException.class);
            verify(exactly(3), postRequestedFor(urlEqualTo(PROCESS_PATH)));
        });
    }

    @Test
    void makesASingleAttemptWhenMaxAttemptsIsOne(WireMockRuntimeInfo wireMock) {
        stubFor(post(urlEqualTo(PROCESS_PATH)).willReturn(aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER)));

        runnerFor(wireMock).withPropertyValues("csc.retry.maxAttempts=1").run(context -> {
            Throwable thrown = catchThrowable(() -> process(context.getBean(SignserverRestClient.class)));

            assertThat(thrown).isInstanceOf(ErrorResultRetryException.class);
            verify(exactly(1), postRequestedFor(urlEqualTo(PROCESS_PATH)));
        });
    }

    private static void process(SignserverRestClient client) {
        client.process("TestSigner", "dummyData1".getBytes(), Map.of(), SignserverProcessEncoding.NONE);
    }

    private static ApplicationContextRunner runnerFor(WireMockRuntimeInfo wireMock) {
        return new ApplicationContextRunner()
                .withUserConfiguration(RetryTestContext.class)
                .withPropertyValues("test.signserver.url=" + wireMock.getHttpBaseUrl() + "/signserver");
    }

    @Configuration
    @EnableRetry
    static class RetryTestContext {

        @Bean
        ResultRetryListener resultRetryListener() {
            return new ResultRetryListener();
        }

        @Bean
        SignserverRestClient signserverRestClient(@Value("${test.signserver.url}") String signserverUrl) {
            return new SignserverRestClient(signserverUrl, SignApiAuthorization.CERTIFICATE, null, null,
                                            new HttpComponentsClientHttpRequestFactory());
        }
    }
}
