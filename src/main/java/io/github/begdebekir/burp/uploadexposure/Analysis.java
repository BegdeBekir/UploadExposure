package io.github.begdebekir.burp.uploadexposure;

import java.net.URI;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.OptionalLong;
import java.util.Set;
import java.util.regex.Pattern;

/** Pure verdict logic for every UploadExposure check (no Burp types, unit-tested offline). */
public final class Analysis {
    private Analysis() {}

    // ---------------------------------------------------------------- access control

    public enum Access { ACCESSIBLE, DENIED, INCONCLUSIVE }

    /**
     * Whether a fetch by someone other than the owner returned the owner's file: a 2xx response that carries the
     * unique content marker, or is byte-identical to what the owner received. A 2xx login page or soft error is DENIED.
     */
    public static Access access(String ownerBody, int status, String body, String marker) {
        if (status <= 0) return Access.INCONCLUSIVE;
        if (status < 200 || status >= 300 || body == null) return Access.DENIED;
        if (marker != null && !marker.isEmpty() && body.contains(marker)) return Access.ACCESSIBLE;
        if (ownerBody != null && !ownerBody.isEmpty() && body.equals(ownerBody)) return Access.ACCESSIBLE;
        return Access.DENIED;
    }

    /** Whether a candidate URL serves the uploaded test file (marker present, or for images the right magic bytes). */
    public static boolean servesTestFile(TestFiles.TestFile f, int status, String latin1Body) {
        if (status < 200 || status >= 300 || latin1Body == null) return false;
        return latin1Body.contains(f.marker()) || TestFiles.hasMagic(f.kind(), latin1Body);
    }

    // ---------------------------------------------------------------- predictability

    public enum Naming { SEQUENTIAL, FILENAME_DERIVED, RANDOM, UNKNOWN }

    /** How two consecutive uploads were named. For SEQUENTIAL, {@code start..end} is the number's span in url1. */
    public record Prediction(Naming naming, long n1, long n2, int start, int end, String detail) {}

    private static final Pattern RANDOMISH = Pattern.compile("(?i)[0-9a-f-]{16,}|[A-Za-z0-9_-]{20,}");

    /**
     * Compares the stored locations of two uploads of different test files. Sequential: the only difference is a
     * number that grew by 1..50. Derived from the file name: the location contains the uploaded file name stem.
     * Random: the differing part is a long hex/UUID/base64-like token.
     */
    public static Prediction predict(String url1, String url2, String stem1, String stem2) {
        if (url1 == null || url2 == null) return new Prediction(Naming.UNKNOWN, 0, 0, -1, -1, "location unknown");
        String p1 = stripQuery(url1), p2 = stripQuery(url2);
        if (stem1 != null && stem2 != null && p1.contains(stem1) && p2.contains(stem2))
            return new Prediction(Naming.FILENAME_DERIVED, 0, 0, -1, -1, "the stored name contains the uploaded file name");
        if (p1.equals(p2)) return new Prediction(Naming.UNKNOWN, 0, 0, -1, -1, "both uploads have the same location");
        int pre = 0;
        while (pre < p1.length() && pre < p2.length() && p1.charAt(pre) == p2.charAt(pre)) pre++;
        int suf = 0;
        while (suf < p1.length() - pre && suf < p2.length() - pre
                && p1.charAt(p1.length() - 1 - suf) == p2.charAt(p2.length() - 1 - suf)) suf++;
        // widen to whole digit runs
        int s = pre;
        while (s > 0 && Character.isDigit(p1.charAt(s - 1))) s--;
        int e1 = p1.length() - suf, e2 = p2.length() - suf;
        while (e1 < p1.length() && Character.isDigit(p1.charAt(e1)) && e2 < p2.length() && Character.isDigit(p2.charAt(e2))) { e1++; e2++; }
        String m1 = p1.substring(s, e1), m2 = p2.substring(s, e2);
        if (!m1.isEmpty() && !m2.isEmpty() && m1.length() <= 18 && m2.length() <= 18 && m1.chars().allMatch(Character::isDigit)
                && m2.chars().allMatch(Character::isDigit)) {
            long n1 = Long.parseLong(m1), n2 = Long.parseLong(m2);
            long d = n2 - n1;
            if (d >= 1 && d <= 50) return new Prediction(Naming.SEQUENTIAL, n1, n2, s, e1, "id " + n1 + " then " + n2);
            return new Prediction(Naming.UNKNOWN, n1, n2, s, e1, "numeric ids " + n1 + " and " + n2 + " are far apart");
        }
        String seg1 = segmentAround(p1, s, e1), seg2 = segmentAround(p2, s, e2);
        if (RANDOMISH.matcher(seg1).find() && RANDOMISH.matcher(seg2).find())
            return new Prediction(Naming.RANDOM, 0, 0, -1, -1, "random-looking names (" + seg1.length() + " chars)");
        return new Prediction(Naming.UNKNOWN, 0, 0, -1, -1, "names differ in \"" + m1 + "\" / \"" + m2 + "\"");
    }

    private static String segmentAround(String p, int s, int e) {
        int a = s, b = e;
        while (a > 0 && p.charAt(a - 1) != '/') a--;
        while (b < p.length() && p.charAt(b) != '/') b++;
        return p.substring(a, b);
    }

    /**
     * URLs of the neighbouring ids: {@code n1-1 .. n1-count} and {@code n2+1 .. n2+count}, never one of our own ids
     * and never below 0. The number is replaced at the span found by {@link #predict}.
     */
    public static List<String> neighbours(String url1, Prediction p, int count, Collection<Long> own) {
        List<String> out = new ArrayList<>();
        if (p.naming() != Naming.SEQUENTIAL || count <= 0) return out;
        for (int i = 1; i <= count; i++) {
            long below = p.n1() - i, above = p.n2() + i;
            if (below >= 0 && !own.contains(below)) out.add(withNumber(url1, p, below));
            if (!own.contains(above)) out.add(withNumber(url1, p, above));
        }
        return out;
    }

    public static String withNumber(String url1, Prediction p, long n) {
        return url1.substring(0, p.start()) + n + url1.substring(p.end());
    }

    // ---------------------------------------------------------------- serving headers

    /** Whether a browser would render a response with this Content-Type as active content (script can run). */
    public static boolean isActive(String contentType) {
        if (contentType == null) return false;
        String c = contentType.toLowerCase(Locale.ROOT);
        return c.contains("text/html") || c.contains("svg") || c.contains("xhtml") || c.contains("text/xml")
                || c.contains("application/xml") || c.contains("javascript") || c.contains("text/xsl");
    }

    /**
     * Problems with how the file is served. An empty list means the headers are fine. Same-origin and inline
     * serving are context (they make the problems worse) but are not problems on their own.
     */
    public static List<String> headerProblems(String uploadedType, String servedType, String nosniff, String csp) {
        List<String> out = new ArrayList<>();
        boolean sandboxed = csp != null && csp.toLowerCase(Locale.ROOT).contains("sandbox");
        if (servedType == null || servedType.isBlank()) out.add("no Content-Type (browsers sniff the content)");
        else if (isActive(servedType) && !isActive(uploadedType) && !sandboxed)
            out.add("served as " + servedType.trim() + " although uploaded as " + uploadedType + " (rendered as active content)");
        if (nosniff == null || !nosniff.toLowerCase(Locale.ROOT).contains("nosniff"))
            out.add("no X-Content-Type-Options: nosniff");
        return out;
    }

    public static boolean isAttachment(String disposition) {
        return disposition != null && disposition.toLowerCase(Locale.ROOT).trim().startsWith("attachment");
    }

    // ---------------------------------------------------------------- metadata on the stored file

    /**
     * Why an image that still carries the uploader's EXIF metadata is exposed, or null when only the owner can fetch
     * it (then the retained metadata is not a finding). {@code readers}: identities other than the owner that received
     * the stored image.
     */
    public static String metadataExposure(boolean signedUrl, boolean publicUploads, List<String> readers) {
        if (signedUrl) return "the stored image is served through a signed URL that is meant to be shared";
        if (publicUploads) return "uploads are public, so every viewer receives it";
        if (readers != null && !readers.isEmpty()) return "the stored image can be fetched by " + String.join(", ", readers);
        return null;
    }

    // ---------------------------------------------------------------- signed URLs

    private static final Set<String> SIG_PARAMS = Set.of("sig", "signature", "x-amz-signature", "x-goog-signature",
            "hmac", "hash", "token", "st", "md5", "key-pair-id", "policy");

    /** True when the URL carries a signature-like query parameter. */
    public static boolean isSigned(String url) {
        for (String[] kv : query(url)) if (SIG_PARAMS.contains(kv[0].toLowerCase(Locale.ROOT)) && !kv[1].isEmpty()) return true;
        return false;
    }

    /** The URL with the signature parameters removed (expiry and other parameters kept). */
    public static String withoutSignature(String url) {
        int q = url.indexOf('?');
        if (q < 0) return url;
        String frag = "";
        int h = url.indexOf('#', q);
        String qs = h < 0 ? url.substring(q + 1) : url.substring(q + 1, h);
        if (h >= 0) frag = url.substring(h);
        StringBuilder sb = new StringBuilder();
        for (String part : qs.split("&")) {
            if (part.isEmpty()) continue;
            int eq = part.indexOf('=');
            String name = eq < 0 ? part : part.substring(0, eq);
            if (SIG_PARAMS.contains(name.toLowerCase(Locale.ROOT))) continue;
            if (sb.length() > 0) sb.append('&');
            sb.append(part);
        }
        return url.substring(0, q) + (sb.length() == 0 ? "" : "?" + sb) + frag;
    }

    private static final DateTimeFormatter AMZ = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'");

    /**
     * The expiry the URL declares, in epoch seconds: {@code expires/exp/e/expiry} (epoch seconds or milliseconds),
     * Azure SAS {@code se} (ISO-8601), or {@code X-Amz-Date/X-Goog-Date + X-Amz-Expires/X-Goog-Expires}.
     */
    public static OptionalLong declaredExpiry(String url) {
        String date = null, plus = null;
        for (String[] kv : query(url)) {
            String k = kv[0].toLowerCase(Locale.ROOT), v = kv[1];
            try {
                switch (k) {
                    case "expires", "exp", "e", "expiry", "expire", "expiration", "valid_until" -> {
                        if (v.matches("\\d{9,13}")) {
                            long n = Long.parseLong(v);
                            return OptionalLong.of(n > 100_000_000_000L ? n / 1000 : n);
                        }
                    }
                    case "se" -> { return OptionalLong.of(Instant.parse(v.replace("%3A", ":").replace("%3a", ":")).getEpochSecond()); }
                    case "x-amz-date", "x-goog-date" -> date = v;
                    case "x-amz-expires", "x-goog-expires" -> plus = v;
                    default -> { }
                }
            } catch (RuntimeException ignored) {
                // not a parseable expiry
            }
        }
        if (date != null && plus != null) {
            try {
                long start = LocalDateTime.parse(date, AMZ).toEpochSecond(ZoneOffset.UTC);
                return OptionalLong.of(start + Long.parseLong(plus));
            } catch (RuntimeException ignored) {
                // fall through
            }
        }
        return OptionalLong.empty();
    }

    /**
     * How long the signed URL stays valid, in seconds from {@code nowEpoch}: the declared lifetime for S3/GCS
     * ({@code X-Amz-Expires} / {@code X-Goog-Expires}, independent of the clock), otherwise the declared expiry minus
     * now. Empty when the URL declares no expiry.
     */
    public static OptionalLong lifetime(String url, long nowEpoch) {
        for (String[] kv : query(url)) {
            String k = kv[0].toLowerCase(Locale.ROOT);
            if ((k.equals("x-amz-expires") || k.equals("x-goog-expires")) && kv[1].matches("\\d{1,10}"))
                return OptionalLong.of(Long.parseLong(kv[1]));
        }
        OptionalLong exp = declaredExpiry(url);
        return exp.isPresent() ? OptionalLong.of(exp.getAsLong() - nowEpoch) : OptionalLong.empty();
    }

    /** A signed URL found in captured traffic and how long it stays valid. */
    public record SignedUrl(String url, long lifetimeSeconds) {}

    private static final Pattern URL_IN_TEXT = Pattern.compile("(?:https?://[^\\s\"'<>()\\\\]+|(?<![\\w/])/[^\\s\"'<>()\\\\]*)\\?[^\\s\"'<>()\\\\]+");

    /**
     * Signed URLs in a response body or header whose declared lifetime exceeds {@code maxSeconds}. Only URLs that
     * carry both a signature parameter and a declared expiry count, so ordinary links with a {@code token} or
     * {@code hash} parameter are never reported. JSON ({@code \\/}, {@code \\u0026}) and HTML ({@code &amp;})
     * escaping is undone first. At most {@code limit} distinct URLs are returned.
     */
    public static List<SignedUrl> longLivedSignedUrls(String text, long nowEpoch, long maxSeconds, int limit) {
        List<SignedUrl> out = new ArrayList<>();
        if (text == null || text.indexOf('?') < 0) return out;
        String t = text.replace("\\/", "/").replace("\\u0026", "&").replace("\\u0026".toUpperCase(Locale.ROOT), "&")
                .replace("&amp;", "&");
        java.util.Set<String> seen = new java.util.HashSet<>();
        java.util.regex.Matcher m = URL_IN_TEXT.matcher(t);
        while (m.find() && out.size() < limit) {
            String u = m.group();
            while (!u.isEmpty() && ",.;:]}".indexOf(u.charAt(u.length() - 1)) >= 0) u = u.substring(0, u.length() - 1);
            if (!seen.add(u) || !isSigned(u)) continue;
            OptionalLong life = lifetime(u, nowEpoch);
            if (life.isPresent() && life.getAsLong() > maxSeconds) out.add(new SignedUrl(u, life.getAsLong()));
        }
        return out;
    }

    /** Rounded, human-readable duration ("30 days", "5 h"). */
    public static String duration(long seconds) {
        if (seconds >= 86_400L * 365 * 2) return Math.round(seconds / (86_400.0 * 365)) + " years";
        if (seconds >= 86_400L * 2) return Math.round(seconds / 86_400.0) + " days";
        if (seconds >= 3600) return Math.round(seconds / 3600.0) + " h";
        return seconds + " s";
    }

    static List<String[]> query(String url) {
        List<String[]> out = new ArrayList<>();
        if (url == null) return out;
        int q = url.indexOf('?');
        if (q < 0) return out;
        int h = url.indexOf('#', q);
        String qs = h < 0 ? url.substring(q + 1) : url.substring(q + 1, h);
        for (String part : qs.split("&")) {
            if (part.isEmpty()) continue;
            int eq = part.indexOf('=');
            out.add(eq < 0 ? new String[]{part, ""} : new String[]{part.substring(0, eq), part.substring(eq + 1)});
        }
        return out;
    }

    // ---------------------------------------------------------------- URLs

    public static String stripQuery(String url) {
        int q = url.indexOf('?');
        int h = url.indexOf('#');
        int cut = q < 0 ? h : (h < 0 ? q : Math.min(q, h));
        return cut < 0 ? url : url.substring(0, cut);
    }

    /** scheme://host:port with default ports made explicit, lower-cased; null when unparseable. */
    public static String origin(String url) {
        try {
            URI u = URI.create(url.replace(" ", "%20"));
            if (u.getScheme() == null || u.getHost() == null) return null;
            String scheme = u.getScheme().toLowerCase(Locale.ROOT);
            int port = u.getPort() > 0 ? u.getPort() : scheme.equals("https") ? 443 : 80;
            return scheme + "://" + u.getHost().toLowerCase(Locale.ROOT) + ":" + port;
        } catch (RuntimeException e) {
            return null;
        }
    }

    public static boolean sameOrigin(String a, String b) {
        String oa = origin(a);
        return oa != null && oa.equals(origin(b));
    }

    /** Path plus query of an absolute URL ("/" when empty). */
    public static String pathAndQuery(String url) {
        int scheme = url.indexOf("://");
        int slash = scheme < 0 ? url.indexOf('/') : url.indexOf('/', scheme + 3);
        int q = url.indexOf('?', scheme < 0 ? 0 : scheme + 3);
        if (slash < 0 || (q >= 0 && q < slash)) return "/" + (q >= 0 ? url.substring(q) : "");
        int h = url.indexOf('#', slash);
        return h < 0 ? url.substring(slash) : url.substring(slash, h);
    }
}
