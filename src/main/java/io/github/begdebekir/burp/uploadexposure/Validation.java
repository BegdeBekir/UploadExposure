package io.github.begdebekir.burp.uploadexposure;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Validation of the settings that can be malformed. Each method returns null when the value is usable, otherwise a
 * short message shown in red next to the field when it changes or is saved, and in the results of every audit that
 * would otherwise skip the phase silently.
 */
public final class Validation {
    private Validation() {}

    static final Set<String> PATTERN_PLACEHOLDERS = Set.of("{filename}", "{stem}", "{id}");
    private static final Pattern PLACEHOLDER = Pattern.compile("\\{[^{}]*\\}");
    private static final Pattern TOKEN = Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]+");
    private static final Pattern METHOD = Pattern.compile("[A-Za-z]{3,16}");

    /** The File URL pattern: blank (not used), or an absolute http(s) URL / absolute path with a known placeholder. */
    public static String pattern(String template) {
        if (template == null || template.isBlank()) return null;
        String t = template.trim();
        if (t.contains(" ")) return "must not contain spaces";
        Matcher m = PLACEHOLDER.matcher(t);
        boolean any = false;
        while (m.find()) {
            if (!PATTERN_PLACEHOLDERS.contains(m.group()))
                return "unknown placeholder " + m.group() + " (use {filename}, {stem} or {id})";
            any = true;
        }
        if (!any) return "needs {filename}, {stem} or {id}; a fixed URL cannot point to each new upload";
        String l = t.toLowerCase(Locale.ROOT);
        if (!l.startsWith("http://") && !l.startsWith("https://") && !(t.startsWith("/") && !t.startsWith("//")))
            return "must be an absolute http(s) URL or a path starting with /";
        String sample = t.replace("{filename}", "a.txt").replace("{stem}", "a").replace("{id}", "1");
        if (Analysis.origin(Locator.resolve("http://example.invalid/upload", sample)) == null)
            return "is not a valid URL";
        return null;
    }

    /** The comma-separated header names removed for the no-credentials fetch. */
    public static String headerList(String list) {
        if (list == null || list.isBlank()) return "is empty: the no-credentials fetch would keep the owner's credentials";
        List<String> bad = new ArrayList<>();
        for (String n : list.split(",")) {
            String h = n.trim();
            if (h.isEmpty()) continue;
            if (!TOKEN.matcher(h).matches()) bad.add("\"" + h + "\"");
        }
        return bad.isEmpty() ? null : "not a header name: " + String.join(", ", bad);
    }

    /** A parsed cleanup request: HTTP method and URL template. */
    public record Cleanup(String method, String target) {}

    /**
     * Parses the cleanup template {@code METHOD target} (the method defaults to DELETE when omitted); the target must
     * contain {@code {url}} or {@code {path}}, otherwise the request could hit something other than our test file.
     * Returns null when the template is not usable (see {@link #cleanupProblem}).
     */
    public static Cleanup cleanup(String template) {
        return cleanupProblem(template) == null ? parseCleanup(template) : null;
    }

    public static String cleanupProblem(String template) {
        Cleanup c = parseCleanup(template);
        if (c == null) return "is empty (expected for example DELETE {url})";
        if (!METHOD.matcher(c.method()).matches()) return "\"" + c.method() + "\" is not an HTTP method";
        String m = c.method().toUpperCase(Locale.ROOT);
        if (m.equals("GET") || m.equals("HEAD") || m.equals("OPTIONS")) return m + " does not delete anything";
        if (!c.target().contains("{url}") && !c.target().contains("{path}"))
            return "needs {url} or {path} so that only UploadExposure's own test files are targeted";
        if (c.target().contains(" ")) return "the URL template must not contain spaces";
        Matcher ph = PLACEHOLDER.matcher(c.target());
        while (ph.find()) if (!ph.group().equals("{url}") && !ph.group().equals("{path}"))
            return "unknown placeholder " + ph.group() + " (use {url} or {path})";
        return null;
    }

    static Cleanup parseCleanup(String template) {
        if (template == null || template.isBlank()) return null;
        String[] mt = template.trim().split("\\s+", 2);
        return mt.length == 2 ? new Cleanup(mt[0], mt[1].trim()) : new Cleanup("DELETE", mt[0]);
    }
}
