package io.github.begdebekir.burp.uploadexposure;

import burp.api.montoya.http.message.requests.HttpRequest;
import io.github.begdebekir.burp.common.Net;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.PatternSyntaxException;

/**
 * Another user's identity: a set of header overrides and optional regex rewrite rules that turn the owner's request
 * into that user's. Parsed from the identities text box (same format as WriteProof), where each identity may start
 * with a {@code [name]} line; lines without a {@code [name]} header belong to a single default identity called "other".
 */
public final class Identity {
    public final String name;
    public final List<String[]> headers;   // {name, value}
    public final List<String[]> rules;      // {regex, replacement}
    public final boolean unauth;            // strip auth headers instead of replacing them

    public Identity(String name, List<String[]> headers, List<String[]> rules, boolean unauth) {
        this.name = name;
        this.headers = headers;
        this.rules = rules;
        this.unauth = unauth;
    }

    /** Parse identities. A line {@code [name]} starts a new identity; {@code Header: value} adds a header override;
     *  {@code regex => replacement} adds a rewrite rule; blank lines and {@code #} comments are ignored. */
    public static List<Identity> parse(String text) {
        List<Identity> out = new ArrayList<>();
        String name = "other";
        List<String[]> headers = new ArrayList<>();
        List<String[]> rules = new ArrayList<>();
        boolean started = false;
        for (String raw : text.split("\r?\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            if (line.startsWith("[") && line.endsWith("]")) {
                if (started) out.add(new Identity(name, headers, rules, false));
                name = line.substring(1, line.length() - 1).trim();
                if (name.isEmpty()) name = "other";
                headers = new ArrayList<>();
                rules = new ArrayList<>();
                started = true;
                continue;
            }
            started = true;
            int arrow = line.indexOf("=>");
            if (arrow > 0 && line.indexOf(':') < 0) {
                rules.add(new String[]{line.substring(0, arrow).trim(), line.substring(arrow + 2).trim()});
                continue;
            }
            int colon = line.indexOf(':');
            if (colon > 0) headers.add(new String[]{line.substring(0, colon).trim(), line.substring(colon + 1).trim()});
        }
        if (started) out.add(new Identity(name, headers, rules, false));
        return out;
    }

    private static final java.util.regex.Pattern HEADER_NAME = java.util.regex.Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]+");

    /**
     * Lines of the identities text that would be skipped: rewrite rules whose regex does not compile (or whose
     * replacement refers to a missing group) and lines that are neither a {@code [name]} line, a {@code Header: value}
     * override with a valid header name, a {@code regex => replacement} rule nor a comment. Empty when all is fine.
     */
    public static List<String> problems(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) return out;
        String name = "other";
        boolean block = false;
        int items = 0;
        for (String raw : text.split("\r?\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            if (line.startsWith("[") && line.endsWith("]")) {
                if (block && items == 0) out.add(empty(name));
                name = line.substring(1, line.length() - 1).trim();
                if (name.isEmpty()) name = "other";
                block = true;
                items = 0;
                continue;
            }
            items++;
            int arrow = line.indexOf("=>");
            if (arrow > 0 && line.indexOf(':') < 0) {
                String regex = line.substring(0, arrow).trim(), repl = line.substring(arrow + 2).trim();
                try {
                    String bad = replacementProblem(repl, java.util.regex.Pattern.compile(regex).matcher("").groupCount());
                    if (bad != null) out.add("[" + name + "] rule \"" + regex + "\": " + bad + " (identity skipped)");
                } catch (PatternSyntaxException e) {
                    out.add("[" + name + "] rule \"" + regex + "\": " + e.getDescription() + " (identity skipped)");
                }
                continue;
            }
            int colon = line.indexOf(':');
            if (colon > 0 && HEADER_NAME.matcher(line.substring(0, colon).trim()).matches()) continue;
            out.add("[" + name + "] unrecognised line \"" + (line.length() > 60 ? line.substring(0, 60) + "..." : line)
                    + "\" (expected Header: value or regex => replacement)");
        }
        if (block && items == 0) out.add(empty(name));
        return out;
    }

    private static String empty(String name) {
        return "[" + name + "] has no header override or rule, so it would fetch with the owner's credentials (it is skipped)";
    }

    /**
     * True when every rewrite rule compiles and its replacement is valid. An identity with a broken rule is skipped as
     * a whole: with the rule silently dropped it could fetch with the owner's own credentials and look like access.
     */
    public boolean isValid() {
        for (String[] rule : rules) {
            try {
                if (replacementProblem(rule[1], java.util.regex.Pattern.compile(rule[0]).matcher("").groupCount()) != null) return false;
            } catch (PatternSyntaxException e) {
                return false; // reported by problems(); the identity is not used
            }
        }
        return true;
    }

    /** True when the identity changes nothing (no header, no rule): it would fetch as the owner and is never used. */
    public boolean isEmpty() {
        return !unauth && headers.isEmpty() && rules.isEmpty();
    }

    /** Why a {@code replaceAll} replacement would throw for a regex with {@code groups} groups, or null. */
    static String replacementProblem(String repl, int groups) {
        for (int i = 0; i < repl.length(); i++) {
            char c = repl.charAt(i);
            if (c == '\\') {
                if (i + 1 >= repl.length()) return "replacement ends with a backslash";
                i++;
            } else if (c == '$') {
                if (i + 1 >= repl.length()) return "replacement ends with $";
                char n = repl.charAt(i + 1);
                if (Character.isDigit(n)) {
                    if (n - '0' > groups) return "replacement refers to group $" + n + " but the regex has " + groups;
                } else if (n != '{') {
                    return "illegal group reference in the replacement (escape $ as \\$)";
                }
            }
        }
        return null;
    }

    /** Apply this identity to the owner's request: replace the named headers and run the rewrite rules. */
    public HttpRequest apply(HttpRequest owner) {
        HttpRequest r = owner;
        for (String[] h : headers) r = Net.removeHeaderAll(r, h[0]).withAddedHeader(h[0], h[1]);
        if (!rules.isEmpty()) {
            String raw = r.toString();
            boolean changed = false;
            for (String[] rule : rules) {
                try {
                    String next = raw.replaceAll(rule[0], rule[1]);
                    if (!next.equals(raw)) { raw = next; changed = true; }
                } catch (PatternSyntaxException | IndexOutOfBoundsException ignored) {
                    // a bad rule is skipped: Save settings shows it next to the field (see problems) and every audit
                    // reports it in the results table and the error log before any request is sent
                }
            }
            if (changed) r = HttpRequest.httpRequest(r.httpService(), raw);
        }
        return r;
    }

    /** Strip common auth-carrying headers to build an unauthenticated variant. */
    public static HttpRequest stripAuth(HttpRequest owner, String headerList) {
        HttpRequest r = owner;
        for (String name : headerList.split("\\s*,\\s*")) if (!name.isBlank()) r = Net.removeHeaderAll(r, name.trim());
        return r;
    }

    public static Identity anonymous() {
        return new Identity("unauthenticated", List.of(), List.of(), true);
    }

    /** The request this identity sends: auth headers stripped for the anonymous identity, overrides applied otherwise. */
    public HttpRequest request(HttpRequest owner, String stripList) {
        return unauth ? stripAuth(owner, stripList) : apply(owner);
    }
}
