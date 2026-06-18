package io.endpointhunter.aggregator;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class UrlNormalizerTest {

    @Test
    void removesDefaultHttpPort() {
        assertEquals("http://example.com/path",
            UrlNormalizer.normalize("http://example.com:80/path"));
    }

    @Test
    void removesDefaultHttpsPort() {
        assertEquals("https://example.com/path",
            UrlNormalizer.normalize("https://example.com:443/path"));
    }

    @Test
    void lowercasesSchemeAndHost() {
        assertEquals("https://example.com/path",
            UrlNormalizer.normalize("HTTPS://EXAMPLE.COM/path"));
    }

    @Test
    void stripsTrailingSlash() {
        assertEquals("https://example.com/api/v1",
            UrlNormalizer.normalize("https://example.com/api/v1/"));
    }

    @Test
    void keepsRootSlash() {
        assertEquals("https://example.com/",
            UrlNormalizer.normalize("https://example.com/"));
    }

    @Test
    void sortsQueryParams() {
        assertEquals("https://example.com/search?a=1&b=2&c=3",
            UrlNormalizer.normalize("https://example.com/search?c=3&a=1&b=2"));
    }

    @Test
    void decodesPercentEncoding() {
        assertEquals("https://example.com/hello world",
            UrlNormalizer.normalize("https://example.com/hello%20world"));
    }
}
