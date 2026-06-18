package io.endpointhunter.aggregator;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.TreeMap;

public class UrlNormalizer {

    public static String normalize(String rawUrl) {
        try {
            URI uri = URI.create(rawUrl);

            String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase() : "http";
            String host = uri.getHost() != null ? uri.getHost().toLowerCase() : "";
            int port = uri.getPort();
            String path = normalizePath(uri.getRawPath());
            String query = normalizeQuery(uri.getRawQuery());

            String authority;
            if (port == -1 || (port == 80 && scheme.equals("http")) || (port == 443 && scheme.equals("https"))) {
                authority = host;
            } else {
                authority = host + ":" + port;
            }

            StringBuilder sb = new StringBuilder(scheme).append("://").append(authority).append(path);
            if (query != null && !query.isEmpty()) sb.append("?").append(query);
            return sb.toString();
        } catch (Exception e) {
            return rawUrl.toLowerCase().replaceAll("/$", "");
        }
    }

    private static String normalizePath(String rawPath) {
        if (rawPath == null || rawPath.isEmpty()) return "/";
        String decoded = decode(rawPath);
        if (decoded.length() > 1 && decoded.endsWith("/")) decoded = decoded.substring(0, decoded.length() - 1);
        return decoded;
    }

    private static String normalizeQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) return null;
        TreeMap<String, String> params = new TreeMap<>();
        for (String pair : rawQuery.split("&")) {
            String[] kv = pair.split("=", 2);
            params.put(decode(kv[0]), kv.length > 1 ? decode(kv[1]) : "");
        }
        StringBuilder sb = new StringBuilder();
        params.forEach((k, v) -> {
            if (sb.length() > 0) sb.append("&");
            sb.append(k).append("=").append(v);
        });
        return sb.toString();
    }

    private static String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return value;
        }
    }
}
