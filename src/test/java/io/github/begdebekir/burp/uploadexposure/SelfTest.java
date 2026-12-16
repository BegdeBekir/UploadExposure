package io.github.begdebekir.burp.uploadexposure;

import io.github.begdebekir.burp.test.T;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.OptionalLong;

/** Offline unit tests of the pure logic: multipart handling, test files, locating, and every verdict rule. */
public final class SelfTest {

    public static void main(String[] args) {
        identities();
        multipart();
        testFiles();
        locator();
        access();
        predictability();
        headers();
        signed();
        urls();
        identityValidation();
        settingsValidation();
        passiveSigned();
        metadataExposure();
        naming();
        T.done();
    }

    static void identities() {
        List<Identity> one = Identity.parse("Cookie: session=abc\n");
        T.eq("single identity named other", "other", one.get(0).name);
        T.eq("single identity header", "Cookie", one.get(0).headers.get(0)[0]);
        List<Identity> multi = Identity.parse("[bob]\nCookie: s=b\n[tenant-b]\nAuthorization: Bearer t\ntenant=1 => tenant=2\n");
        T.eq("two identities", 2, multi.size());
        T.eq("second identity name", "tenant-b", multi.get(1).name);
        T.eq("rewrite rule parsed", 1, multi.get(1).rules.size());
        T.check("comments only = no identity", Identity.parse("# nothing\n").isEmpty());
        T.check("anonymous identity strips auth", Identity.anonymous().unauth);
    }

    static final String CT = "multipart/form-data; boundary=----XyZ";
    static final String BODY = "------XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nmy doc\r\n"
            + "------XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report.pdf\"\r\nContent-Type: application/pdf\r\n\r\n"
            + "%PDF-1.4 data\r\n------XyZ--\r\n";

    static void multipart() {
        T.eq("boundary parsed", "----XyZ", Multipart.boundary(CT));
        T.eq("quoted boundary parsed", "a b", Multipart.boundary("multipart/form-data; boundary=\"a b\""));
        T.check("no boundary for json", Multipart.boundary("application/json") == null);
        Multipart.FilePart p = Multipart.findFilePart(CT, BODY);
        T.check("file part found", p != null);
        T.eq("file field name", "file", p.fieldName());
        T.eq("original filename", "report.pdf", p.filename());
        T.eq("original content type", "application/pdf", p.contentType());
        T.eq("content span", "%PDF-1.4 data", BODY.substring(p.contentStart(), p.contentEnd()));
        String rebuilt = Multipart.rebuild(BODY, p, "uxabc.txt", "text/plain", "HELLO");
        T.check("rebuilt keeps other fields", rebuilt.contains("name=\"title\"\r\n\r\nmy doc\r\n"));
        T.check("rebuilt has new filename", rebuilt.contains("filename=\"uxabc.txt\""));
        T.check("rebuilt has new content type", rebuilt.contains("Content-Type: text/plain\r\n\r\nHELLO\r\n------XyZ--"));
        T.check("rebuilt drops old content", !rebuilt.contains("%PDF"));
        T.check("no file part in a plain form", Multipart.findFilePart(CT, "------XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n------XyZ--\r\n") == null);
        String noCt = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.png\"\r\n\r\nDATA\r\n--b--\r\n";
        Multipart.FilePart p2 = Multipart.findFilePart("multipart/form-data; boundary=b", noCt);
        T.check("rebuild adds a missing Content-Type", Multipart.rebuild(noCt, p2, "y.png", "image/png", "Z").contains("filename=\"y.png\"\r\nContent-Type: image/png\r\n\r\nZ\r\n"));
        T.eq("ext lower-cased", "jpg", Multipart.ext("A.JPG"));
    }

    static void testFiles() {
        T.eq("pdf original -> text test file", TestFiles.Kind.TEXT, TestFiles.kindFor("report.pdf", "application/pdf"));
        T.eq("jpeg original -> jpeg test file", TestFiles.Kind.JPEG, TestFiles.kindFor("me.jpeg", null));
        T.eq("image/png -> png test file", TestFiles.Kind.PNG, TestFiles.kindFor("blob", "image/png"));
        T.eq("gif original -> png test file", TestFiles.Kind.PNG, TestFiles.kindFor("a.gif", "image/gif"));

        TestFiles.TestFile t = TestFiles.make(TestFiles.Kind.TEXT);
        T.check("text file carries its marker", t.latin1().contains(t.marker()));
        T.check("marker differs from file name", !t.filename().contains(t.marker()) && !t.marker().contains(t.stem()));
        T.eq("text file name", t.stem() + ".txt", t.filename());
        T.check("text test file is not markup", !t.latin1().contains("<"));
        T.check("two test files have different markers", !t.marker().equals(TestFiles.make(TestFiles.Kind.TEXT).marker()));

        TestFiles.TestFile png = TestFiles.make(TestFiles.Kind.PNG);
        T.check("png has png magic", TestFiles.hasMagic(TestFiles.Kind.PNG, png.latin1()));
        T.check("png carries the marker", png.latin1().contains(png.marker()));
        T.check("png tEXt chunk follows IHDR", png.latin1().startsWith("tEXt", 37));
        T.check("png tEXt CRC is valid", TestFiles.pngChunkCrcOk(png.content(), 33));
        T.check("png IHDR CRC is valid", TestFiles.pngChunkCrcOk(png.content(), 8));
        T.check("png still decodes", decodes(png.content()));

        TestFiles.TestFile jpg = TestFiles.jpegWithExif();
        T.check("jpeg has jpeg magic", TestFiles.hasMagic(TestFiles.Kind.JPEG, jpg.latin1()));
        T.check("jpeg carries the EXIF marker", jpg.latin1().contains(jpg.exifMarker()));
        T.check("jpeg carries the content marker", jpg.latin1().contains(jpg.marker()));
        T.check("jpeg has an Exif APP1 segment", jpg.latin1().contains("ÿá") && jpg.latin1().contains("Exif\0\0II*\0"));
        T.check("jpeg still decodes", decodes(jpg.content()));
        T.check("plain jpeg has no EXIF marker", TestFiles.make(TestFiles.Kind.JPEG).exifMarker() == null);
        byte[] exif = TestFiles.exif("ABCDEFGH");
        T.eq("EXIF Artist value offset is 26 in TIFF", "ABCDEFGH", new String(exif, 6 + 26, 8, StandardCharsets.ISO_8859_1));
        T.check("text has no magic", !TestFiles.hasMagic(TestFiles.Kind.TEXT, "anything"));
    }

    static boolean decodes(byte[] b) {
        try {
            return javax.imageio.ImageIO.read(new java.io.ByteArrayInputStream(b)) != null;
        } catch (java.io.IOException e) {
            return false;
        }
    }

    static void locator() {
        String req = "https://app.example/api/upload";
        List<String> c = Locator.candidates(req, null, null, "{\"ok\":true,\"id\":7,\"url\":\"/files/7\"}", "ux1.txt", "ux1", null);
        T.eq("json url field first", "https://app.example/files/7", c.get(0));
        List<String> nested = Locator.candidates(req, null, null, "{\"file\":{\"meta\":{\"x\":1},\"href\":\"https://cdn.example/u/abc\"}}", "a.txt", "a", null);
        T.eq("nested json href", "https://cdn.example/u/abc", nested.get(0));
        List<String> loc = Locator.candidates(req, "/files/9", null, "{\"url\":\"/files/9\"}", "a.txt", "a", null);
        T.eq("Location header first, no duplicates", List.of("https://app.example/files/9"), loc);
        List<String> html = Locator.candidates(req, null, null, "<p>Saved: <a href=\"/uploads/2024/ux9.txt\">ux9.txt</a></p>", "ux9.txt", "ux9", null);
        T.eq("html link with the file name", "https://app.example/uploads/2024/ux9.txt", html.get(0));
        List<String> tpl = Locator.candidates(req, null, null, "{\"ok\":true,\"fileId\":\"f-42\"}", "a.txt", "a", "/blobs/{id}");
        T.eq("template with {id}", List.of("https://app.example/blobs/f-42"), tpl);
        List<String> tpl2 = Locator.candidates(req, null, null, "OK", "my file.txt", "my file", "https://s3.example/b/{filename}");
        T.eq("template with {filename}", List.of("https://s3.example/b/my%20file.txt"), tpl2);
        T.check("nothing found without hints", Locator.candidates(req, null, null, "{\"ok\":true}", "a.txt", "a", "").isEmpty());
        T.eq("relative path resolves against the request", "https://app.example/api/f/1", Locator.resolve(req, "f/1"));
        T.eq("protocol-relative resolves", "https://cdn.example/x", Locator.resolve(req, "//cdn.example/x"));
        T.check("plain words are not urls", !Locator.urlish("hello") && !Locator.urlish("a b") && Locator.urlish("/x"));
    }

    static void access() {
        String owner = "UploadExposure test file UXCabc\n";
        T.eq("marker in 200 = accessible", Analysis.Access.ACCESSIBLE, Analysis.access(owner, 200, owner, "UXCabc"));
        T.eq("identical bytes = accessible", Analysis.Access.ACCESSIBLE, Analysis.access("\u0089PNGxyz", 200, "\u0089PNGxyz", "UXCnone"));
        T.eq("403 = denied", Analysis.Access.DENIED, Analysis.access(owner, 403, "forbidden", "UXCabc"));
        T.eq("200 login page = denied", Analysis.Access.DENIED, Analysis.access(owner, 200, "<form>login</form>", "UXCabc"));
        T.eq("302 = denied", Analysis.Access.DENIED, Analysis.access(owner, 302, "", "UXCabc"));
        T.eq("no response = inconclusive", Analysis.Access.INCONCLUSIVE, Analysis.access(owner, -1, "", "UXCabc"));
        TestFiles.TestFile t = TestFiles.make(TestFiles.Kind.TEXT);
        T.check("serves test file: marker", Analysis.servesTestFile(t, 200, "x " + t.marker()));
        T.check("serves test file: not on 404", !Analysis.servesTestFile(t, 404, t.marker()));
        T.check("serves test file: not an echo of the file name", !Analysis.servesTestFile(t, 200, "{\"name\":\"" + t.filename() + "\"}"));
        TestFiles.TestFile p = TestFiles.make(TestFiles.Kind.PNG);
        T.check("re-encoded png still recognised by magic", Analysis.servesTestFile(p, 200, "\u0089PNG\r\n\u001a\nother"));
    }

    static void predictability() {
        Analysis.Prediction seq = Analysis.predict("https://h/files/41", "https://h/files/42", "ux1", "ux2");
        T.eq("sequential ids", Analysis.Naming.SEQUENTIAL, seq.naming());
        T.eq("sequential n1", 41L, seq.n1());
        T.eq("sequential n2", 42L, seq.n2());
        T.eq("digit-boundary ids", Analysis.Naming.SEQUENTIAL, Analysis.predict("https://h/f/9/raw", "https://h/f/10/raw", "a", "b").naming());
        T.eq("shared leading digit widened", 11L, Analysis.predict("https://h/f/11.txt", "https://h/f/12.txt", "a", "b").n1());
        T.eq("gap of 3 still sequential (other users uploading)", Analysis.Naming.SEQUENTIAL,
                Analysis.predict("https://h/f/100", "https://h/f/103", "a", "b").naming());
        T.eq("far apart numbers are not sequential", Analysis.Naming.UNKNOWN, Analysis.predict("https://h/f/100", "https://h/f/90000", "a", "b").naming());
        T.eq("decreasing numbers are not sequential", Analysis.Naming.UNKNOWN, Analysis.predict("https://h/f/12", "https://h/f/11", "a", "b").naming());
        T.eq("uuid names are random", Analysis.Naming.RANDOM, Analysis.predict(
                "https://h/f/550e8400-e29b-41d4-a716-446655440000", "https://h/f/9a1f0c22-7b11-4c33-8e55-0123456789ab", "uxk2j4h5g6f7", "uxq9w8e7r6t5").naming());
        T.eq("file name kept = derived", Analysis.Naming.FILENAME_DERIVED, Analysis.predict(
                "https://h/up/uxaaaa.txt", "https://h/up/uxbbbb.txt", "uxaaaa", "uxbbbb").naming());
        T.eq("query does not count for derivation", Analysis.Naming.SEQUENTIAL,
                Analysis.predict("https://h/f/5?n=uxa", "https://h/f/6?n=uxb", "uxa", "uxb").naming());
        T.eq("short tokens are unknown", Analysis.Naming.UNKNOWN, Analysis.predict("https://h/f/ab", "https://h/f/cd", "a", "b").naming());

        List<String> n = Analysis.neighbours("https://h/files/41?x=1", seq, 2, List.of(41L, 42L));
        T.eq("neighbours ±2", List.of("https://h/files/40?x=1", "https://h/files/43?x=1", "https://h/files/39?x=1", "https://h/files/44?x=1"), n);
        Analysis.Prediction low = Analysis.predict("https://h/f/1", "https://h/f/2", "a", "b");
        T.check("no negative neighbour ids", Analysis.neighbours("https://h/f/1", low, 3, List.of(1L, 2L)).stream().noneMatch(u -> u.contains("/f/-")));
        T.check("own ids never probed", Analysis.neighbours("https://h/f/1", low, 3, List.of(1L, 2L)).stream().noneMatch(u -> u.endsWith("/f/1") || u.endsWith("/f/2")));
        T.check("no neighbours for random names", Analysis.neighbours("https://h/f/x", new Analysis.Prediction(Analysis.Naming.RANDOM, 0, 0, -1, -1, ""), 3, List.of()).isEmpty());
        T.check("no neighbours when N = 0", Analysis.neighbours("https://h/files/41", seq, 0, List.of()).isEmpty());
    }

    static void headers() {
        T.check("html is active", Analysis.isActive("text/html; charset=utf-8"));
        T.check("svg is active", Analysis.isActive("image/svg+xml"));
        T.check("plain text is not active", !Analysis.isActive("text/plain"));
        T.check("png is not active", !Analysis.isActive("image/png"));
        List<String> bad = Analysis.headerProblems("text/plain", "text/html", null, null);
        T.eq("text served as html + no nosniff = 2 problems", 2, bad.size());
        T.check("problem names the served type", bad.get(0).contains("text/html"));
        T.check("correct type + nosniff = ok", Analysis.headerProblems("text/plain", "text/plain; charset=utf-8", "nosniff", null).isEmpty());
        T.eq("only nosniff missing", List.of("no X-Content-Type-Options: nosniff"), Analysis.headerProblems("image/png", "image/png", null, null));
        T.check("CSP sandbox neutralises the active type", Analysis.headerProblems("text/plain", "text/html", "nosniff", "sandbox").isEmpty());
        T.check("missing Content-Type is a problem", Analysis.headerProblems("text/plain", null, "nosniff", null).get(0).contains("no Content-Type"));
        T.check("uploading html served as html is not a type mismatch", Analysis.headerProblems("text/html", "text/html", "nosniff", null).isEmpty());
        T.check("attachment detected", Analysis.isAttachment("attachment; filename=\"a.txt\""));
        T.check("inline is not attachment", !Analysis.isAttachment("inline") && !Analysis.isAttachment(null));
    }

    static void signed() {
        T.check("sig param = signed", Analysis.isSigned("https://h/f/1?expires=1700000000&sig=abc"));
        T.check("S3 presigned = signed", Analysis.isSigned("https://b.s3.amazonaws.com/k?X-Amz-Date=20240101T000000Z&X-Amz-Expires=300&X-Amz-Signature=ff"));
        T.check("plain query is not signed", !Analysis.isSigned("https://h/f/1?download=1"));
        T.check("empty sig is not signed", !Analysis.isSigned("https://h/f/1?sig="));
        T.eq("signature removed, expiry kept", "https://h/f/1?expires=17", Analysis.withoutSignature("https://h/f/1?expires=17&sig=abc"));
        T.eq("only signature param -> no query", "https://h/f/1", Analysis.withoutSignature("https://h/f/1?signature=abc"));
        T.eq("S3 signature removed", "https://h/k?X-Amz-Expires=300", Analysis.withoutSignature("https://h/k?X-Amz-Expires=300&X-Amz-Signature=ff"));
        T.eq("epoch seconds expiry", OptionalLong.of(1700000000L), Analysis.declaredExpiry("https://h/f?expires=1700000000&sig=a"));
        T.eq("epoch millis expiry", OptionalLong.of(1700000000L), Analysis.declaredExpiry("https://h/f?exp=1700000000123&sig=a"));
        T.eq("S3 date + expires", OptionalLong.of(1704067200L + 300), Analysis.declaredExpiry("https://h/k?X-Amz-Date=20240101T000000Z&X-Amz-Expires=300&X-Amz-Signature=ff"));
        T.eq("Azure se", OptionalLong.of(1704067200L), Analysis.declaredExpiry("https://h/c/b?se=2024-01-01T00%3A00%3A00Z&sig=x"));
        T.check("no expiry declared", Analysis.declaredExpiry("https://h/f?sig=a").isEmpty());
        T.check("non-numeric expires ignored", Analysis.declaredExpiry("https://h/f?expires=never&sig=a").isEmpty());
    }

    static void urls() {
        T.check("same origin with default port", Analysis.sameOrigin("https://a.example/x", "https://A.example:443/y"));
        T.check("different host is not same origin", !Analysis.sameOrigin("https://a.example/x", "https://cdn.a.example/x"));
        T.check("different port is not same origin", !Analysis.sameOrigin("http://h:8080/x", "http://h/x"));
        T.eq("path and query", "/f/1?a=b", Analysis.pathAndQuery("https://h:8443/f/1?a=b#frag"));
        T.eq("root path", "/", Analysis.pathAndQuery("https://h"));
        T.eq("query without path", "/?a=1", Analysis.pathAndQuery("https://h?a=1"));
        T.eq("strip query", "https://h/f/1", Analysis.stripQuery("https://h/f/1?x=2#y"));
    }

    static void identityValidation() {
        T.check("valid identities: no problem", Identity.problems("# c\nCookie: s=1\n[b]\nAuthorization: Bearer x\nid=1 => id=2\n(\\d+) => $1\n").isEmpty());
        T.check("blank text: no problem", Identity.problems("").isEmpty() && Identity.problems(null).isEmpty());
        List<String> bad = Identity.problems("[t]\n([a-z => x\n");
        T.check("invalid regex reported with the identity name", bad.size() == 1 && bad.get(0).startsWith("[t] rule"));
        List<String> grp = Identity.problems("a(b) => $2\n");
        T.check("replacement with a missing group reported", grp.size() == 1 && grp.get(0).contains("group $2"));
        T.check("replacement ending in $ reported", Identity.problems("a => b$\n").size() == 1);
        T.check("replacement ending in a backslash reported", Identity.problems("a => b\\\n").size() == 1);
        T.check("escaped dollar is fine", Identity.problems("a => \\$1\n").isEmpty());
        List<String> line = Identity.problems("Cookie session=x\n");
        T.check("line without colon or arrow reported", line.size() == 1 && line.get(0).contains("unrecognised line"));
        T.check("invalid header name reported", Identity.problems("Bad Header: x\n").size() == 1);
        List<String> empty = Identity.problems("[a]\n[b]\nCookie: s=b\n[c]\n");
        T.check("empty identity blocks reported (a and c)", empty.size() == 2 && empty.get(0).startsWith("[a]") && empty.get(1).startsWith("[c]"));
        T.check("an empty identity is detected", Identity.parse("[a]\n").get(0).isEmpty());
        T.check("anonymous identity is not empty", !Identity.anonymous().isEmpty());
        T.eq("replacementProblem ok", null, Identity.replacementProblem("x$1y", 1));
        T.check("identity with a broken rule is invalid", !Identity.parse("[t]\nCookie: s=1\n([a => x\n").get(0).isValid());
        T.check("identity with a bad group reference is invalid", !Identity.parse("a(b) => $3\n").get(0).isValid());
        T.check("identity with good rules is valid", Identity.parse("Cookie: s=1\nid=1 => id=2\n").get(0).isValid());
        UploadExposureExtension.Settings broken = new UploadExposureExtension.Settings("[ok]\nCookie: s=2\n[broken]\n([a-z => x\n",
                "Cookie", false, true, "", 3, true, 0, false, "DELETE {url}", true, true, 0, true, 168);
        T.check("identity with a broken rule never used (would fetch as the owner)", broken.ids().size() == 1 && broken.ids().get(0).name.equals("ok"));
    }

    static void settingsValidation() {
        T.eq("blank pattern is fine", null, Validation.pattern("  "));
        T.eq("path pattern with {id}", null, Validation.pattern("/files/{id}"));
        T.eq("absolute pattern with {filename}", null, Validation.pattern("https://cdn.example.com/u/{filename}"));
        T.eq("pattern with {stem}", null, Validation.pattern("/u/{stem}.txt"));
        T.check("pattern without placeholder rejected", Validation.pattern("/files/1") != null && Validation.pattern("/files/1").contains("needs"));
        T.check("unknown placeholder rejected", Validation.pattern("/files/{uuid}").contains("{uuid}"));
        T.check("relative pattern rejected", Validation.pattern("files/{id}") != null);
        T.check("protocol-relative pattern rejected", Validation.pattern("//cdn/{id}") != null);
        T.check("pattern with spaces rejected", Validation.pattern("/a b/{id}") != null);
        T.check("unparseable pattern rejected", Validation.pattern("https://[bad/{id}") != null);
        T.eq("default header list is fine", null, Validation.headerList("Cookie, Authorization, X-Api-Key"));
        T.check("empty header list rejected", Validation.headerList(" ") != null);
        T.check("bad header name rejected", Validation.headerList("Cookie, Auth Token").contains("\"Auth Token\""));
        T.eq("DELETE {url} is fine", null, Validation.cleanupProblem("DELETE {url}"));
        T.eq("bare {url} is fine", null, Validation.cleanupProblem("{url}"));
        T.eq("POST with {path} is fine", null, Validation.cleanupProblem("POST /api/delete?f={path}"));
        T.eq("bare {url} defaults to DELETE", "DELETE", Validation.cleanup("{url}").method());
        T.eq("method and target parsed", "/x{path}", Validation.cleanup("POST /x{path}").target());
        T.check("empty cleanup rejected", Validation.cleanupProblem("") != null && Validation.cleanup("") == null);
        T.check("GET cleanup rejected", Validation.cleanupProblem("GET {url}") != null);
        T.check("cleanup without placeholder rejected", Validation.cleanupProblem("DELETE /files/1").contains("{url}"));
        T.check("non-method rejected", Validation.cleanupProblem("DEL@ {url}") != null);
        T.check("unknown cleanup placeholder rejected", Validation.cleanupProblem("DELETE {url}?x={id}").contains("{id}"));
        UploadExposureExtension.Settings d = UploadExposureExtension.Settings.DEFAULTS;
        T.eq("defaults use the anonymous fetch", 1, d.ids().size());
        UploadExposureExtension.Settings withEmpty = new UploadExposureExtension.Settings("[a]\n[b]\nCookie: s=b\n", d.strip(), false,
                true, "/files/1", 3, true, 0, false, "DELETE {url}", true, true, 0, true, 168);
        T.eq("empty identity never used (would fetch as owner)", 1, withEmpty.ids().size());
        T.eq("the usable identity is b", "b", withEmpty.ids().get(0).name);
        T.eq("invalid pattern not used", "", withEmpty.usablePattern());
    }

    static void passiveSigned() {
        long now = 1_700_000_000L;
        String json = "{\"url\":\"https:\\/\\/cdn.example\\/f\\/1?expires=" + (now + 90L * 86400) + "\\u0026sig=abc\",\"thumb\":\"/f/2?expires=" + (now + 600) + "&sig=def\"}";
        List<Analysis.SignedUrl> found = Analysis.longLivedSignedUrls(json, now, 7 * 86400, 10);
        T.eq("one long-lived signed URL in JSON", 1, found.size());
        T.eq("JSON escaping undone", "https://cdn.example/f/1?expires=" + (now + 90L * 86400) + "&sig=abc", found.get(0).url());
        T.eq("lifetime from the declared expiry", 90L * 86400, found.get(0).lifetimeSeconds());
        T.check("short-lived URL not reported", Analysis.longLivedSignedUrls("/f/2?expires=" + (now + 600) + "&sig=def", now, 3600, 10).isEmpty());
        T.check("signature without expiry not reported", Analysis.longLivedSignedUrls("https://h/f?sig=abc", now, 1, 10).isEmpty());
        T.check("expiry without signature not reported", Analysis.longLivedSignedUrls("https://h/f?expires=" + (now + 1_000_000), now, 1, 10).isEmpty());
        String s3 = "<a href=\"https://b.s3.amazonaws.com/k?X-Amz-Date=20240101T000000Z&amp;X-Amz-Expires=604800&amp;X-Amz-Signature=ff\">x</a>";
        List<Analysis.SignedUrl> f3 = Analysis.longLivedSignedUrls(s3, now, 3600, 10);
        T.check("S3 lifetime from X-Amz-Expires, HTML escaping undone", f3.size() == 1 && f3.get(0).lifetimeSeconds() == 604800 && f3.get(0).url().contains("&X-Amz-Signature"));
        T.check("S3 7 days not over a 7-day limit", Analysis.longLivedSignedUrls(s3, now, 604800, 10).isEmpty());
        String dup = "/f/1?expires=" + (now + 999999) + "&sig=a /f/1?expires=" + (now + 999999) + "&sig=a /f/2?expires=" + (now + 999999) + "&sig=b";
        T.eq("duplicates removed", 2, Analysis.longLivedSignedUrls(dup, now, 60, 10).size());
        T.eq("limit applied", 1, Analysis.longLivedSignedUrls(dup, now, 60, 1).size());
        T.check("trailing punctuation trimmed", Analysis.longLivedSignedUrls("see /f/1?expires=" + (now + 999999) + "&sig=a.", now, 60, 10).get(0).url().endsWith("sig=a"));
        T.eq("lifetime: none declared", OptionalLong.empty(), Analysis.lifetime("https://h/f?sig=a", now));
        T.eq("duration days", "90 days", Analysis.duration(90L * 86400));
        T.eq("duration rounds to the nearest day", "30 days", Analysis.duration(30L * 86400 - 5));
        T.eq("duration hours", "5 h", Analysis.duration(5 * 3600 + 7));
        T.eq("duration years", "3 years", Analysis.duration(3L * 365 * 86400));
        T.check("JSON is textual", UploadExposureExtension.textual("application/json; charset=utf-8"));
        T.check("image is not textual", !UploadExposureExtension.textual("image/png"));
    }

    static void metadataExposure() {
        T.eq("owner-only image: not exposed", null, Analysis.metadataExposure(false, false, List.of()));
        T.check("readable by another identity: exposed", Analysis.metadataExposure(false, false, List.of("other", "unauthenticated")).contains("other, unauthenticated"));
        T.check("public uploads: exposed", Analysis.metadataExposure(false, true, List.of()) != null);
        T.check("signed URL: exposed", Analysis.metadataExposure(true, false, null) != null);
    }

    static void naming() {
        T.eq("descriptive extension name", "UploadExposure \u2013 Stored Upload Exposure Auditor", UploadExposureExtension.NAME);
        T.eq("short tab name", "UploadExposure", UploadExposureExtension.TAB);
        T.check("name suffix tells what it does", UploadExposureExtension.NAME.startsWith(UploadExposureExtension.TAB + " \u2013 "));
    }
}
