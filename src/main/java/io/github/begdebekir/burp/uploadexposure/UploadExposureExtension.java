package io.github.begdebekir.burp.uploadexposure;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.OptionalLong;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * UploadExposure — audits what happens to a file <b>after</b> it is uploaded.
 *
 * <p>From one multipart upload request it uploads its own harmless marker file as the owner, finds where the file is
 * stored and then audits the <b>stored</b> file: who can fetch it (other identities, no credentials), whether its
 * storage name is predictable and neighbouring files are reachable, how it is served (Content-Type, nosniff,
 * disposition, origin), whether signed download URLs enforce their signature and expiry, and whether a file others
 * can read still carries the uploader's EXIF metadata. Every verdict is backed by the owner's own fetch of the same
 * file as the control.</p>
 *
 * <p><b>Why the audit is a manual tool and not an active scan check.</b> An audit uploads new files to the target
 * (a state change that a scan of every multipart request in scope would repeat without the tester's consent), needs
 * other users' identities that the tester chooses for this application, chains several dependent steps (two uploads,
 * locating each file, fetches as every identity, neighbour probes, optional cleanup of its own files) and, for the
 * signed-URL expiry test, waits up to the configured number of seconds. It therefore runs only from the context-menu
 * action, and its confirmed findings are added to the site map with {@code siteMap().add} (failures are logged).
 * The part that needs no request at all — signed file URLs in captured responses that stay valid for longer than the
 * configured limit — is a {@link PassiveScanCheck} ({@link Passive}).</p>
 */
public class UploadExposureExtension implements BurpExtension {
    /** Shown in Burp's Extensions list and the BApp Store; the tab and log prefix keep the short name. */
    static final String NAME = "UploadExposure \u2013 Stored Upload Exposure Auditor";
    static final String TAB = "UploadExposure";
    static final String MENU = "UploadExposure: audit this upload";

    static final String ISSUE_ACCESS = "Uploaded file readable by other users (UploadExposure)";
    static final String ISSUE_PREDICT = "Predictable upload location with accessible files (UploadExposure)";
    static final String ISSUE_HEADERS = "Uploaded file served with unsafe headers (UploadExposure)";
    static final String ISSUE_EXIF = "Upload metadata (EXIF) not stripped (UploadExposure)";
    static final String ISSUE_SIG = "Signed upload URL works without its signature (UploadExposure)";
    static final String ISSUE_EXPIRY = "Signed upload URL still valid after expiry (UploadExposure)";
    static final String ISSUE_LONG_SIGNED = "Long-lived signed file URL (UploadExposure)";
    static final Color ERROR_RED = new Color(0xC0, 0x30, 0x30);

    private MontoyaApi api;
    private ExecutorService pool;
    /** Set on the EDT when the tab is built, read by worker threads: volatile and null-checked. */
    private volatile ResultsTable table;
    /** Latest settings snapshot, refreshed on the EDT whenever a field changes; read by the passive scan check. */
    private volatile Settings current = Settings.DEFAULTS;
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger audited = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();
    private final AtomicInteger failedRequests = new AtomicInteger();
    private final AtomicInteger errors = new AtomicInteger();

    private JTextArea identities;
    private JTextField unauthStrip;
    private JTextField locationPattern;
    private JTextField cleanupTemplate;
    private JCheckBox testUnauth;
    private JCheckBox expectPrivate;
    private JCheckBox checkMetadata;
    private JCheckBox cleanup;
    private JCheckBox reportIssues;
    private JCheckBox inScopeOnly;
    private JSpinner neighbours;
    private JSpinner signedWait;
    private JSpinner delayMs;
    private JCheckBox passiveSigned;
    private JSpinner signedMaxHours;
    private JLabel stats;
    private JLabel identitiesError;
    private JLabel patternError;
    private JLabel stripError;
    private JLabel cleanupError;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "uploadexposure", 3);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(TAB, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.scanner().registerPassiveScanCheck(new Passive(), ScanCheckType.PER_REQUEST);
        api.extension().registerUnloadingHandler(() -> {
            if (pool != null) pool.shutdownNow();
            ResultsTable t = table;
            if (t != null) t.saveNow();
        });
        api.logging().logToOutput(NAME + " loaded — right-click a multipart file upload and choose \"" + MENU
                + "\". Configure other users' identities in the " + TAB + " tab first.");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        identities = Ui.area(6, Ui.pref(api, "ux.ids",
                "# Headers of ANOTHER user that replace the owner's (one block per identity).\n"
                        + "# Cookie: session=OTHER_USER_SESSION\n"
                        + "# Several users? start each with a [name] line; regex => replacement lines rewrite the request:\n"
                        + "# [other-tenant]\n# Authorization: Bearer TENANT_B_TOKEN\n"), mono);
        unauthStrip = new JTextField(Ui.pref(api, "ux.strip", "Cookie, Authorization, X-Api-Key, X-Auth-Token, X-Access-Token"), 36);
        locationPattern = new JTextField(Ui.pref(api, "ux.pattern", ""), 36);
        locationPattern.setToolTipText("Used when the upload response does not reveal the file location, e.g. "
                + "https://cdn.example.com/uploads/{filename} or /files/{id}. Placeholders: {filename}, {stem}, {id} (id-like JSON values of the upload response).");
        cleanupTemplate = new JTextField(Ui.pref(api, "ux.cleanupTpl", "DELETE {url}"), 20);
        cleanupTemplate.setToolTipText("Request sent as the owner for every test file UploadExposure created: METHOD and a URL "
                + "template with {url} (the file URL) or {path} (its path and query).");
        testUnauth = new JCheckBox("Also fetch with no credentials", Ui.prefBool(api, "ux.unauth", true));
        expectPrivate = new JCheckBox("Uploads should be private to the uploader", Ui.prefBool(api, "ux.private", true));
        expectPrivate.setToolTipText("Untick for public uploads (avatars, public attachments): access by others is then shown but not reported.");
        checkMetadata = new JCheckBox("Check EXIF kept on exposed files (extra JPEG upload)", Ui.prefBool(api, "ux.meta", true));
        checkMetadata.setToolTipText("Uploads a JPEG with a marked EXIF tag. Reported only when the stored image still carries "
                + "the tag AND someone other than the owner can fetch it (or uploads are public, or it is served by a signed URL).");
        cleanup = new JCheckBox("Delete my test files afterwards", Ui.prefBool(api, "ux.cleanup", false));
        reportIssues = new JCheckBox("Report findings as Burp issues", Ui.prefBool(api, "ux.issues", true));
        inScopeOnly = new JCheckBox("Only fetch in-scope URLs", Ui.prefBool(api, "ux.scope", true));
        neighbours = new JSpinner(new SpinnerNumberModel(clamp(parseInt(Ui.pref(api, "ux.neighbours", "3"), 3), 0, 20), 0, 20, 1));
        signedWait = new JSpinner(new SpinnerNumberModel(clamp(parseInt(Ui.pref(api, "ux.wait", "0"), 0), 0, 3600), 0, 3600, 5));
        signedWait.setToolTipText("Maximum seconds to wait before re-fetching a signed URL to test its expiry (0 = skip). "
                + "When the URL declares an earlier expiry, UploadExposure waits only until just after it.");
        delayMs = new JSpinner(new SpinnerNumberModel(clamp(parseInt(Ui.pref(api, "ux.delay", "0"), 0), 0, 10000), 0, 10000, 50));
        passiveSigned = new JCheckBox("Passive scan: report signed file URLs valid longer than", Ui.prefBool(api, "ux.passiveSigned", true));
        passiveSigned.setToolTipText("Passive scan check (no requests): signed download URLs in captured responses whose "
                + "declared lifetime exceeds the limit (Burp Suite Professional).");
        signedMaxHours = new JSpinner(new SpinnerNumberModel(clamp(parseInt(Ui.pref(api, "ux.signedMaxHours", "168"), 168), 1, 87600), 1, 87600, 24));
        stats = Ui.plainLabel(statsText());
        identitiesError = errorLabel();
        patternError = errorLabel();
        stripError = errorLabel();
        cleanupError = errorLabel();

        JButton save = Ui.button("Save settings", e -> saveSettings());
        Runnable refresh = this::refreshSettings;
        javax.swing.event.DocumentListener dl = new javax.swing.event.DocumentListener() {
            @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { refresh.run(); }
            @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { refresh.run(); }
            @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { refresh.run(); }
        };
        for (javax.swing.text.JTextComponent t : new javax.swing.text.JTextComponent[]{identities, unauthStrip, locationPattern, cleanupTemplate})
            t.getDocument().addDocumentListener(dl);
        for (JCheckBox b : new JCheckBox[]{testUnauth, expectPrivate, checkMetadata, cleanup, reportIssues, inScopeOnly, passiveSigned})
            b.addItemListener(e -> refresh.run());
        for (JSpinner sp : new JSpinner[]{neighbours, signedWait, delayMs, signedMaxHours}) sp.addChangeListener(e -> refresh.run());

        JPanel left = Ui.stack(Ui.titled("Other users' identities (headers; [name] lines for several)", Ui.scroll(identities)),
                identitiesError);
        JPanel right = Ui.stack(
                Ui.field("File URL pattern (if not in the response): ", locationPattern),
                patternError,
                Ui.field("Headers removed for the no-credentials fetch: ", unauthStrip),
                stripError,
                Ui.row(new JLabel("Neighbouring ids to probe (\u00b1N):"), neighbours,
                        new JLabel("Signed URL expiry wait (s):"), signedWait,
                        new JLabel("Delay (ms):"), delayMs),
                Ui.row(testUnauth, expectPrivate, checkMetadata),
                Ui.row(cleanup, new JLabel("Cleanup request:"), cleanupTemplate),
                cleanupError,
                Ui.row(passiveSigned, signedMaxHours, new JLabel("hours")),
                Ui.row(reportIssues, inScopeOnly),
                Ui.row(save, stats));
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(left);
        config.add(right);

        ResultsTable t = new ResultsTable(api,
                new String[]{"#", "Upload", "File URL", "Check", "Identity", "Status / length", "Verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class});
        t.persistIn("table");
        t.setReportTitle("UploadExposure \u2014 stored upload exposure audit");
        t.setColumnWidths(45, 260, 300, 150, 110, 100, 420);
        table = t;

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("UploadExposure \u2014 who can fetch the file you just uploaded, and how it is served",
                "Uploads its own harmless marker file as the owner, finds where it is stored, then audits the stored file: "
                        + "access by other identities and without credentials, predictable storage names and neighbouring ids, "
                        + "serving headers and origin, signed-URL signature and expiry, and EXIF kept on files others can read. "
                        + "Red = High, orange = Medium, yellow = Low."), BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(t, BorderLayout.CENTER);
        refreshSettings();
        return root;
    }

    private static JLabel errorLabel() {
        JLabel l = Ui.plainLabel(" ");
        l.setForeground(ERROR_RED);
        return l;
    }

    /** Re-reads the settings snapshot and the inline validation messages. Must be called on the EDT. */
    private void refreshSettings() {
        if (identities == null || cleanupError == null) return; // still building the tab
        current = settings();
        showProblems();
    }

    /** Shows every malformed setting in red next to its field. Must be called on the EDT. */
    private void showProblems() {
        List<String> ids = Identity.problems(identities.getText());
        identitiesError.setText(ids.isEmpty() ? " " : "Skipped: " + String.join("; ", ids));
        String p = Validation.pattern(locationPattern.getText());
        patternError.setText(p == null ? " " : "File URL pattern " + p + " (it will be ignored)");
        String h = Validation.headerList(unauthStrip.getText());
        stripError.setText(h == null ? " " : "Headers list " + h);
        String c = Validation.cleanupProblem(cleanupTemplate.getText());
        cleanupError.setText(c == null ? " " : "Cleanup request " + c + (cleanup.isSelected() ? " (cleanup will be skipped)" : ""));
    }

    private void saveSettings() {
        refreshSettings();
        Ui.savePref(api, "ux.ids", identities.getText());
        Ui.savePref(api, "ux.strip", unauthStrip.getText());
        Ui.savePref(api, "ux.pattern", locationPattern.getText());
        Ui.savePref(api, "ux.cleanupTpl", cleanupTemplate.getText());
        Ui.savePrefBool(api, "ux.unauth", testUnauth.isSelected());
        Ui.savePrefBool(api, "ux.private", expectPrivate.isSelected());
        Ui.savePrefBool(api, "ux.meta", checkMetadata.isSelected());
        Ui.savePrefBool(api, "ux.cleanup", cleanup.isSelected());
        Ui.savePrefBool(api, "ux.issues", reportIssues.isSelected());
        Ui.savePrefBool(api, "ux.scope", inScopeOnly.isSelected());
        Ui.savePrefBool(api, "ux.passiveSigned", passiveSigned.isSelected());
        Ui.savePref(api, "ux.neighbours", String.valueOf(neighbours.getValue()));
        Ui.savePref(api, "ux.wait", String.valueOf(signedWait.getValue()));
        Ui.savePref(api, "ux.delay", String.valueOf(delayMs.getValue()));
        Ui.savePref(api, "ux.signedMaxHours", String.valueOf(signedMaxHours.getValue()));
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; } // parsing fallback: the default is intended
    }

    private static int clamp(int v, int min, int max) {
        return Math.max(min, Math.min(max, v));
    }

    private String statsText() {
        return "Uploads audited: " + audited.get() + " | Findings: " + findings.get()
                + " | Failed requests: " + failedRequests.get() + " | Errors: " + errors.get();
    }

    private void showStats() {
        Ui.later(() -> { if (stats != null) stats.setText(statsText()); });
    }

    /**
     * Every setting, read from the Swing components on the event thread only. Audits run on worker threads and the
     * passive check on a scanner thread; both receive this immutable snapshot and never touch a Swing component.
     */
    record Settings(String identities, String strip, boolean unauth, boolean expectPrivate, String pattern, int neighbours,
                    boolean metadata, int signedWait, boolean cleanup, String cleanupTemplate, boolean issues,
                    boolean scopeOnly, int delay, boolean passiveSigned, int signedMaxHours) {
        static final Settings DEFAULTS = new Settings("", "Cookie, Authorization, X-Api-Key, X-Auth-Token, X-Access-Token",
                true, true, "", 3, true, 0, false, "DELETE {url}", true, true, 0, true, 168);

        /** The identities to fetch as: the configured ones that change something and have no broken rule, plus the no-credentials fetch. */
        List<Identity> ids() {
            List<Identity> ids = new ArrayList<>();
            for (Identity i : Identity.parse(identities)) if (!i.isEmpty() && i.isValid()) ids.add(i);
            if (unauth) ids.add(Identity.anonymous());
            return List.copyOf(ids);
        }

        /** The File URL pattern when it is valid, otherwise "" (the audit reports that it was ignored). */
        String usablePattern() {
            return Validation.pattern(pattern) == null ? pattern : "";
        }
    }

    /** Reads every setting from the Swing components. Must be called on the EDT. */
    Settings settings() {
        return new Settings(identities.getText(), unauthStrip.getText(), testUnauth.isSelected(), expectPrivate.isSelected(),
                locationPattern.getText(), (Integer) neighbours.getValue(), checkMetadata.isSelected(),
                (Integer) signedWait.getValue(), cleanup.isSelected(), cleanupTemplate.getText(), reportIssues.isSelected(),
                inScopeOnly.isSelected(), (Integer) delayMs.getValue(), passiveSigned.isSelected(),
                (Integer) signedMaxHours.getValue());
    }

    // ------------------------------------------------------------------ engine

    /** The upload's file part, or null when the request is not a multipart file upload. */
    static Multipart.FilePart filePart(HttpRequest req) {
        if (req == null) return null;
        String m = req.method();
        if (!"POST".equalsIgnoreCase(m) && !"PUT".equalsIgnoreCase(m) && !"PATCH".equalsIgnoreCase(m)) return null;
        String ct = req.headerValue("Content-Type");
        if (ct == null || !ct.toLowerCase(Locale.ROOT).contains("multipart/")) return null;
        return Multipart.findFilePart(ct, latin1(req.body()));
    }

    static String latin1(ByteArray b) {
        return b == null ? "" : new String(b.getBytes(), StandardCharsets.ISO_8859_1);
    }

    static String latin1(HttpRequestResponse rr) {
        return Net.ok(rr) ? latin1(rr.response().body()) : "";
    }

    /** One located upload: the test file, the owner's upload exchange, the file URL and the owner's fetch of it. */
    record Located(TestFiles.TestFile file, HttpRequestResponse upload, String url, HttpRequestResponse fetch, String why) {
        boolean found() { return url != null; }
    }

    /** One audit of one upload request. Runs on the worker pool. */
    final class Audit {
        final HttpRequest owner;
        final Settings s;
        final String body;
        final Multipart.FilePart part;
        final List<Identity> ids;
        final String pattern;
        final List<String> created = new ArrayList<>();

        Audit(HttpRequest owner, Settings s) {
            this.owner = owner;
            this.s = s;
            this.body = latin1(owner.body());
            this.part = Multipart.findFilePart(owner.headerValue("Content-Type"), body);
            this.ids = s.ids();
            this.pattern = s.usablePattern();
        }

        /** Malformed settings are reported in the results and the error log before anything is sent, never dropped silently. */
        void reportSettingProblems() {
            List<String> problems = new ArrayList<>();
            for (String p : Identity.problems(s.identities())) problems.add("identities: " + p);
            String pat = Validation.pattern(s.pattern());
            if (pat != null) problems.add("File URL pattern " + pat + "; it is ignored");
            String strip = Validation.headerList(s.strip());
            if (strip != null) problems.add("headers removed for the no-credentials fetch: " + strip);
            for (String p : problems) {
                row("Settings", "\u2014", null, null, "SETTING SKIPPED \u00b7 " + p, null, null);
                api.logging().logToError(TAB + ": invalid setting while auditing " + owner.url() + ": " + p);
            }
        }

        void run() {
            try {
                audited.incrementAndGet();
                reportSettingProblems();
                if (part == null) { row("Upload", "—", null, null, "SKIPPED · not a multipart file upload", null, null); return; }
                if (s.scopeOnly() && !owner.isInScope()) {
                    row("Upload", "—", null, null, "SKIPPED · the upload URL is not in Burp's scope", null, null);
                    return;
                }
                TestFiles.Kind kind = TestFiles.kindFor(part.filename(), part.contentType());
                Located l1 = uploadAndLocate(TestFiles.make(kind));
                if (!l1.found()) {
                    row("Locate file", "owner", null, l1.upload(), "NOT LOCATED · " + l1.why(), ResultsTable.YELLOW, msgs("Owner upload", l1.upload()));
                    return;
                }
                row("Locate file", "owner", l1.url(), l1.fetch(), "LOCATED · " + l1.file().filename() + " (" + l1.file().contentType() + ")",
                        null, msgs("Owner upload", l1.upload(), "Owner fetch", l1.fetch()));
                boolean signed = Analysis.isSigned(l1.url());
                boolean othersRead = checkAccess(l1, signed);
                checkHeaders(l1);
                if (signed) checkSignature(l1);
                checkPredictable(l1, othersRead);
                if (s.metadata()) checkMetadata(signed);
                if (signed) checkExpiry(l1);
                if (s.cleanup()) cleanUp();
            } catch (Throwable t) {
                errors.incrementAndGet();
                api.logging().logToError(TAB + ": error auditing the upload " + owner.method() + " " + owner.url() + ": " + t
                        + "\n" + stack(t));
                row("Audit", "\u2014", null, null, "ERROR \u00b7 the audit stopped: " + t + " (see the extension's error output)", null, null);
            } finally {
                showStats();
            }
        }

        // -------------------------------------------------------------- upload + locate

        Located uploadAndLocate(TestFiles.TestFile f) {
            String nb = Multipart.rebuild(body, part, f.filename(), f.contentType(), f.latin1());
            HttpRequest r = owner.withBody(ByteArray.byteArray(nb.getBytes(StandardCharsets.ISO_8859_1)));
            HttpRequestResponse up = send(r);
            if (!Net.ok(up)) return new Located(f, up, null, null, "no response to the test upload");
            int st = Net.status(up);
            if (st >= 400) return new Located(f, up, null, null, "the test upload was rejected (status " + st + ")");
            HttpResponse resp = up.response();
            List<String> cands = Locator.candidates(owner.url(), resp.headerValue("Location"), resp.headerValue("Content-Location"),
                    resp.bodyToString(), f.filename(), f.stem(), pattern);
            int tried = 0;
            for (String c : cands) {
                if (tried >= 12) break;
                if (s.scopeOnly() && !api.scope().isInScope(c)) continue;
                tried++;
                HttpRequestResponse g = send(fileGet(c));
                if (Analysis.servesTestFile(f, Net.status(g), latin1(g))) {
                    created.add(c);
                    return new Located(f, up, c, g, null);
                }
            }
            String hint = pattern.isEmpty() && !s.pattern().isBlank() ? "the File URL pattern is invalid and was ignored ("
                    + Validation.pattern(s.pattern()) + ")" : pattern.isEmpty() ? "set a File URL pattern" : "check the File URL pattern";
            String why = cands.isEmpty()
                    ? "the upload response does not reveal the file location; " + hint
                    : "none of " + tried + " candidate location(s) served the test file to the owner; " + hint;
            return new Located(f, up, null, null, why);
        }

        /** A GET for the file as the owner: the upload's headers on the same origin, a bare request elsewhere. */
        HttpRequest fileGet(String url) {
            if (Analysis.sameOrigin(url, owner.url())) {
                HttpRequest r = owner.withMethod("GET").withPath(Analysis.pathAndQuery(url)).withBody("");
                for (String h : new String[]{"Content-Type", "Content-Length", "Transfer-Encoding", "Origin"}) r = Net.removeHeaderAll(r, h);
                return r;
            }
            return HttpRequest.httpRequestFromUrl(url);
        }

        // -------------------------------------------------------------- checks

        boolean checkAccess(Located l, boolean signed) {
            if (signed) {
                row("Access control", "—", l.url(), null, "SIGNED URL · anyone holding the full URL may fetch it by design; "
                        + "signature and expiry enforcement are checked separately", null, null);
                return false;
            }
            if (ids.isEmpty()) {
                row("Access control", "—", l.url(), null, "NOT TESTED · no other identity configured and the no-credentials fetch is off", null, null);
                return false;
            }
            String ownerBody = latin1(l.fetch());
            List<String> who = new ArrayList<>();
            List<HttpRequestResponse> ev = new ArrayList<>();
            for (Identity id : ids) {
                HttpRequestResponse rr = send(id.request(fileGet(l.url()), s.strip()));
                Analysis.Access a = Analysis.access(ownerBody, Net.status(rr), latin1(rr), l.file().marker());
                boolean hit = a == Analysis.Access.ACCESSIBLE;
                String verdict = a.name() + (hit && !s.expectPrivate() ? " · uploads are marked public, not reported" : "");
                row("Access control", id.name, l.url(), rr, verdict, hit && s.expectPrivate() ? ResultsTable.RED : null,
                        msgs("Owner fetch (control)", l.fetch(), "Fetch as " + id.name, rr));
                if (hit) { who.add(id.name); ev.add(rr); }
            }
            if (!who.isEmpty() && s.expectPrivate()) {
                List<String> names = new ArrayList<>();
                for (String w : who) names.add(Text.html(w));
                List<HttpRequestResponse> all = new ArrayList<>();
                all.add(l.upload());
                all.add(l.fetch());
                all.addAll(ev);
                issue(l.upload(), ISSUE_ACCESS,
                        "A test file uploaded as the owner through <b>" + Text.html(owner.method() + " " + owner.url()) + "</b> is stored at "
                                + Issues.code(l.url()) + ". Fetching it as these identities returned the owner's file (its unique content marker "
                                + Issues.code(l.file().marker()) + " was in the response):" + Issues.ul(names)
                                + "The owner's own fetch is attached as the control.",
                        "Authorize every download of an uploaded file against the user (or share) it belongs to, or serve private files "
                                + "only through short-lived signed URLs. Do not rely on the file URL being unknown.",
                        "Uploaded files often hold personal data (documents, invoices, ID scans). When the storage location does not "
                                + "enforce access control, any user — or anyone on the internet — who learns or guesses the URL can read them.",
                        AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, all.toArray(new HttpRequestResponse[0]));
            }
            return !who.isEmpty();
        }

        void checkHeaders(Located l) {
            HttpResponse r = l.fetch().response();
            String ct = r.headerValue("Content-Type");
            List<String> problems = Analysis.headerProblems(l.file().contentType(), ct, r.headerValue("X-Content-Type-Options"),
                    r.headerValue("Content-Security-Policy"));
            boolean same = Analysis.sameOrigin(l.url(), owner.url());
            String ctx = (same ? "same origin as the application" : "separate origin " + Analysis.origin(l.url()))
                    + ", " + (Analysis.isAttachment(r.headerValue("Content-Disposition")) ? "attachment" : "inline")
                    + ", Content-Type " + (ct == null ? "(none)" : ct);
            if (problems.isEmpty()) {
                row("Serving headers", "owner", l.url(), l.fetch(), "HEADERS OK · " + ctx, null, msgs("Owner fetch", l.fetch()));
                return;
            }
            row("Serving headers", "owner", l.url(), l.fetch(), "UNSAFE HEADERS · " + String.join("; ", problems) + " · " + ctx,
                    ResultsTable.YELLOW, msgs("Owner upload", l.upload(), "Owner fetch", l.fetch()));
            List<String> items = new ArrayList<>();
            for (String p : problems) items.add(Text.html(p));
            issue(l.upload(), ISSUE_HEADERS,
                    "The uploaded test file (" + Issues.code(l.file().contentType()) + ") is served from " + Issues.code(l.url())
                            + " with these problems:" + Issues.ul(items) + "Context: " + Text.html(ctx) + ".",
                    "Serve uploaded files with the Content-Type they were validated as (or application/octet-stream), add "
                            + "<code>X-Content-Type-Options: nosniff</code> and <code>Content-Disposition: attachment</code>, and preferably "
                            + "serve them from a separate, cookieless sandbox domain.",
                    "A file served with an active Content-Type, or without nosniff, can be rendered as HTML or script by the browser. "
                            + "On the application's own origin that turns a file upload into stored cross-site scripting.",
                    AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN, l.upload(), l.fetch());
        }

        void checkSignature(Located l) {
            String u = Analysis.withoutSignature(l.url());
            HttpRequestResponse rr = send(Identity.stripAuth(fileGet(u), s.strip()));
            Analysis.Access a = Analysis.access(latin1(l.fetch()), Net.status(rr), latin1(rr), l.file().marker());
            LinkedHashMap<String, HttpRequestResponse> m = msgs("Owner fetch (signed)", l.fetch(), "Fetch without signature", rr);
            if (a != Analysis.Access.ACCESSIBLE) {
                row("Signed URL signature", "unauthenticated", u, rr, "SIGNATURE ENFORCED · the URL without its signature was refused", null, m);
                return;
            }
            row("Signed URL signature", "unauthenticated", u, rr, "SIGNATURE NOT ENFORCED · the file is served without the signature",
                    ResultsTable.RED, m);
            issue(l.upload(), ISSUE_SIG,
                    "The upload is served through the signed URL " + Issues.code(l.url()) + ", but the same URL with the signature "
                            + "parameters removed (" + Issues.code(u) + ") returned the file without any credentials.",
                    "Verify the signature (HMAC over the path, expiry and any other constraints) on every request to the storage "
                            + "endpoint and refuse requests without a valid one.",
                    "A signed URL is only a capability if the signature is checked. Without it the file is effectively public to "
                            + "anyone who can form the unsigned URL.",
                    AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, l.upload(), l.fetch(), rr);
        }

        void checkPredictable(Located l1, boolean othersRead) {
            Located l2 = uploadAndLocate(TestFiles.make(l1.file().kind()));
            if (!l2.found()) {
                row("Predictable location", "owner", l1.url(), l2.upload(), "INCONCLUSIVE · second upload: " + l2.why(), null,
                        msgs("Second upload", l2.upload()));
                return;
            }
            Analysis.Prediction p = Analysis.predict(l1.url(), l2.url(), l1.file().stem(), l2.file().stem());
            boolean predictable = p.naming() == Analysis.Naming.SEQUENTIAL || p.naming() == Analysis.Naming.FILENAME_DERIVED;
            int reachable = 0, probed = 0;
            List<String> summary = new ArrayList<>();
            if (p.naming() == Analysis.Naming.SEQUENTIAL && s.neighbours() > 0) {
                // Baseline: an id that cannot exist, to recognise a "soft 404" that answers 200.
                HttpRequestResponse none = send(fileGet(Analysis.withNumber(l1.url(), p, p.n2() + 1_000_000_007L)));
                int noneStatus = Net.status(none), noneLen = Net.length(none);
                List<Long> own = List.of(p.n1(), p.n2());
                for (String n : Analysis.neighbours(l1.url(), p, s.neighbours(), own)) {
                    if (s.scopeOnly() && !api.scope().isInScope(n)) continue;
                    // Only the status and length are kept: other users' content is never stored.
                    HttpRequestResponse rr = send(fileGet(n));
                    int st = Net.status(rr), len = Net.length(rr);
                    probed++;
                    boolean soft404 = noneStatus >= 200 && noneStatus < 300 && len == noneLen;
                    if (st >= 200 && st < 300 && len > 0 && !soft404) {
                        reachable++;
                        summary.add(Analysis.pathAndQuery(n) + " → " + st + "/" + len);
                    }
                }
            }
            boolean exposed = s.expectPrivate() && (othersRead || reachable > 0);
            String verdict = p.naming().name().replace('_', ' ') + " · " + p.detail()
                    + (probed > 0 ? " · neighbouring ids reachable by the owner: " + reachable + "/" + probed
                    + (summary.isEmpty() ? "" : " (" + String.join(", ", summary) + ")") : "");
            Color c = predictable && exposed ? ResultsTable.ORANGE : predictable ? ResultsTable.YELLOW : null;
            row("Predictable location", "owner", l2.url(), l2.fetch(), verdict, c,
                    msgs("First upload", l1.upload(), "Second upload", l2.upload(), "Owner fetch of the second file", l2.fetch()));
            if (predictable && exposed) {
                String why = (othersRead ? "the test file was readable by another identity" : "")
                        + (othersRead && reachable > 0 ? " and " : "")
                        + (reachable > 0 ? reachable + " of " + probed + " neighbouring ids returned a file to the owner (only status and length were recorded)" : "");
                issue(l1.upload(), ISSUE_PREDICT,
                        "Two consecutive test uploads were stored at " + Issues.code(l1.url()) + " and " + Issues.code(l2.url())
                                + ": the location is <b>" + Text.html(p.naming().name().toLowerCase(Locale.ROOT).replace('_', ' ')) + "</b> ("
                                + Text.html(p.detail()) + "). The files are also accessible: " + Text.html(why) + ".",
                        "Store uploads under random, unguessable identifiers (at least 128 bits) and enforce access control on every "
                                + "download; never derive the storage name from the user-supplied file name or a counter.",
                        "Predictable storage names let an attacker enumerate every uploaded file. Combined with missing access control "
                                + "this exposes all users' uploads.",
                        AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM, l1.upload(), l2.upload(), l2.fetch());
            }
        }

        /**
         * Metadata kept on the <b>stored</b> file matters only when the file is exposed: the EXIF marker must still be
         * served AND someone other than the owner must be able to fetch the image (another identity or no
         * credentials), or uploads are public by design, or the file is served through a shareable signed URL.
         */
        void checkMetadata(boolean signed) {
            TestFiles.TestFile f = TestFiles.jpegWithExif();
            Located l = uploadAndLocate(f);
            if (!l.found()) {
                row("Metadata (EXIF)", "owner", null, l.upload(), "INCONCLUSIVE \u00b7 JPEG test file: " + l.why(), null, msgs("JPEG upload", l.upload()));
                return;
            }
            boolean kept = latin1(l.fetch()).contains(f.exifMarker());
            LinkedHashMap<String, HttpRequestResponse> m = msgs("JPEG upload", l.upload(), "Owner fetch", l.fetch());
            if (!kept) {
                row("Metadata (EXIF)", "owner", l.url(), l.fetch(), "EXIF STRIPPED \u00b7 the EXIF Artist tag was removed", null, m);
                return;
            }
            List<String> readers = new ArrayList<>();
            HttpRequestResponse readerRr = null;
            if (!signed && s.expectPrivate()) {
                String ownerBody = latin1(l.fetch());
                for (Identity id : ids) {
                    HttpRequestResponse rr = send(id.request(fileGet(l.url()), s.strip()));
                    if (Analysis.access(ownerBody, Net.status(rr), latin1(rr), f.marker()) != Analysis.Access.ACCESSIBLE) continue;
                    readers.add(id.name);
                    m.put("Fetch as " + id.name, rr);
                    if (readerRr == null) readerRr = rr;
                }
            }
            String exposure = Analysis.metadataExposure(signed, !s.expectPrivate(), readers);
            if (exposure == null) {
                row("Metadata (EXIF)", "owner", l.url(), l.fetch(), "EXIF RETAINED \u00b7 not reported: "
                        + (ids.isEmpty() ? "no other identity configured and the no-credentials fetch is off, exposure not tested"
                        : "only the owner can fetch the stored image"), null, m);
                return;
            }
            row("Metadata (EXIF)", "owner", l.url(), l.fetch(), "EXIF RETAINED \u00b7 the EXIF Artist tag " + f.exifMarker()
                    + " is still served, and " + exposure, ResultsTable.YELLOW, m);
            issue(l.upload(), ISSUE_EXIF,
                    "A JPEG uploaded with the EXIF Artist tag " + Issues.code(f.exifMarker()) + " is stored at " + Issues.code(l.url())
                            + " and served with the tag still present. The stored file is exposed: " + Text.html(exposure) + ".",
                    "Strip metadata (EXIF, XMP, IPTC) from uploaded images, for example by re-encoding them, before storing or serving them.",
                    "Photos carry EXIF metadata such as GPS coordinates, device serial numbers, names and timestamps. When the "
                            + "stored file can be fetched by other users or anonymously, that personal data of the uploader leaks with it.",
                    AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN,
                    Issues.markRequest(l.upload(), f.exifMarker()), Issues.markResponse(l.fetch(), f.exifMarker()),
                    readerRr == null ? null : Issues.markResponse(readerRr, f.exifMarker()));
        }

        void checkExpiry(Located l) {
            if (s.signedWait() <= 0) {
                row("Signed URL expiry", "unauthenticated", l.url(), null,
                        "NOT TESTED · set \"Signed URL expiry wait\" above 0 s to re-fetch the URL later", null, null);
                return;
            }
            OptionalLong exp = Analysis.declaredExpiry(l.url());
            long now = System.currentTimeMillis() / 1000;
            long wait = s.signedWait();
            String note = exp.isPresent() ? "declared expiry " + (exp.getAsLong() - now) + " s ahead at the time of the test" : "no declared expiry";
            if (exp.isPresent() && exp.getAsLong() - now + 2 <= s.signedWait()) wait = Math.max(0, exp.getAsLong() - now + 2);
            else if (exp.isPresent()) note += ", beyond the configured wait";
            if (!sleepSeconds(wait)) return;
            HttpRequestResponse rr = send(Identity.stripAuth(fileGet(l.url()), s.strip()));
            Analysis.Access a = Analysis.access(latin1(l.fetch()), Net.status(rr), latin1(rr), l.file().marker());
            long after = System.currentTimeMillis() / 1000;
            boolean expired = exp.isPresent() && after > exp.getAsLong();
            LinkedHashMap<String, HttpRequestResponse> m = msgs("Owner fetch (signed)", l.fetch(), "Re-fetch after " + wait + " s", rr);
            if (a != Analysis.Access.ACCESSIBLE) {
                row("Signed URL expiry", "unauthenticated", l.url(), rr,
                        (expired ? "EXPIRY ENFORCED" : "NO LONGER VALID") + " after " + wait + " s · " + note, null, m);
                return;
            }
            if (!expired) {
                row("Signed URL expiry", "unauthenticated", l.url(), rr, "STILL VALID after " + wait + " s · " + note, null, m);
                return;
            }
            row("Signed URL expiry", "unauthenticated", l.url(), rr, "EXPIRED URL STILL VALID · fetched " + (after - exp.getAsLong())
                    + " s after its declared expiry", ResultsTable.ORANGE, m);
            issue(l.upload(), ISSUE_EXPIRY,
                    "The signed URL " + Issues.code(l.url()) + " declares an expiry. Fetching it without credentials "
                            + (after - exp.getAsLong()) + " s <b>after</b> that expiry still returned the file.",
                    "Include the expiry in the signed data and refuse requests after it on the server side. Keep lifetimes short.",
                    "A signed URL that never expires is a permanent public link: once it leaks (logs, Referer headers, shared "
                            + "messages, browser history) the file stays readable forever.",
                    AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM, l.upload(), l.fetch(), rr);
        }

        void cleanUp() {
            Validation.Cleanup c = Validation.cleanup(s.cleanupTemplate());
            if (c == null) {
                String why = Validation.cleanupProblem(s.cleanupTemplate());
                row("Cleanup", "owner", null, null, "CLEANUP SKIPPED \u00b7 the cleanup request " + why + "; "
                        + created.size() + " test file(s) left in place", null, null);
                api.logging().logToError(TAB + ": cleanup skipped for " + owner.url() + ": the cleanup request " + why);
                return;
            }
            for (String u : created) {
                String t = c.target().replace("{url}", u).replace("{path}", Analysis.pathAndQuery(u));
                try {
                    t = Locator.resolve(owner.url(), t);
                } catch (RuntimeException e) {
                    row("Cleanup", "owner", u, null, "CLEANUP SKIPPED \u00b7 the cleanup URL " + t + " is not valid", null, null);
                    api.logging().logToError(TAB + ": cleanup of " + u + " skipped, invalid cleanup URL " + t + ": " + e);
                    continue;
                }
                if (s.scopeOnly() && !api.scope().isInScope(t)) {
                    row("Cleanup", "owner", t, null, "CLEANUP SKIPPED \u00b7 out of Burp's scope", null, null);
                    continue;
                }
                HttpRequestResponse rr = send(fileGet(t).withMethod(c.method()));
                int st = Net.status(rr);
                row("Cleanup", "owner", t, rr, (st >= 200 && st < 300 ? "DELETED" : "CLEANUP FAILED") + " \u00b7 " + c.method() + " \u2192 " + st, null,
                        msgs("Cleanup request", rr));
            }
        }

        // -------------------------------------------------------------- plumbing

        HttpRequestResponse send(HttpRequest r) {
            HttpRequestResponse rr = Net.send(api, r);
            if (!Net.ok(rr)) {
                // Net.send already logged the cause to the error output; count it so the tab shows it.
                failedRequests.incrementAndGet();
                showStats();
            }
            if (s.delay() > 0) Workers.sleep(s.delay());
            return rr;
        }

        boolean sleepSeconds(long secs) {
            long end = System.currentTimeMillis() + secs * 1000;
            while (System.currentTimeMillis() < end) {
                if (Thread.currentThread().isInterrupted()) return false;
                Workers.sleep(Math.min(250, Math.max(1, end - System.currentTimeMillis())));
            }
            return !Thread.currentThread().isInterrupted();
        }

        void row(String check, String who, String fileUrl, HttpRequestResponse shown, String verdict, Color color,
                 LinkedHashMap<String, HttpRequestResponse> m) {
            ResultsTable t = table;
            if (t == null) {
                api.logging().logToError(TAB + ": the results tab is not ready; row dropped: " + check + " " + verdict);
                return;
            }
            t.add(new Object[]{counter.incrementAndGet(), owner.url(), fileUrl == null ? "—" : fileUrl, check, who,
                    shown == null || !Net.ok(shown) ? "—" : Net.status(shown) + " / " + Net.length(shown), verdict}, color, m);
        }

        void issue(HttpRequestResponse base, String name, String detail, String remediation, String background,
                   AuditIssueSeverity sev, AuditIssueConfidence conf, HttpRequestResponse... evidence) {
            findings.incrementAndGet();
            if (!s.issues()) return;
            try {
                // A manual audit is not a scanner task, so its confirmed findings are added to the site map.
                api.siteMap().add(Issues.issue(name, detail, remediation, background, base, sev, conf, evidence));
            } catch (RuntimeException e) {
                errors.incrementAndGet();
                api.logging().logToError(TAB + ": could not add the issue \"" + name + "\" for " + owner.url()
                        + " to the site map (Burp issues need Burp Suite Professional; the result is still in the "
                        + TAB + " table): " + e);
            }
        }
    }

    static LinkedHashMap<String, HttpRequestResponse> msgs(Object... labelAndRr) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < labelAndRr.length; i += 2) {
            if (labelAndRr[i + 1] instanceof HttpRequestResponse rr) m.put(String.valueOf(labelAndRr[i]), rr);
        }
        return m;
    }

    private static String stack(Throwable t) {
        java.io.StringWriter w = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(w));
        return w.toString();
    }

    /** Bodies larger than this are not searched by the passive check (signed URLs live in small API responses). */
    static final int MAX_PASSIVE_BODY = 1_000_000;

    /**
     * Passive scan check (Burp Suite Professional; sends nothing): signed download URLs found in captured responses
     * (body or {@code Location} header) whose declared lifetime exceeds the configured limit. Only URLs that carry
     * both a signature parameter and a declared expiry are considered. Reads the volatile settings snapshot.
     */
    private final class Passive implements PassiveScanCheck {
        @Override public String checkName() { return TAB + " long-lived signed file URLs"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse rr) {
            Settings s = current;
            if (!s.passiveSigned() || rr == null || rr.request() == null || !rr.hasResponse()) return AuditResult.auditResult();
            try {
                HttpResponse resp = rr.response();
                StringBuilder text = new StringBuilder();
                String loc = resp.headerValue("Location");
                if (loc != null) text.append(loc).append('\n');
                if (textual(resp.headerValue("Content-Type")) && resp.body().length() <= MAX_PASSIVE_BODY) text.append(resp.bodyToString());
                long max = s.signedMaxHours() * 3600L;
                List<Analysis.SignedUrl> found = Analysis.longLivedSignedUrls(text.toString(), System.currentTimeMillis() / 1000, max, 10);
                if (found.isEmpty()) return AuditResult.auditResult();
                List<String> items = new ArrayList<>();
                List<String> needles = new ArrayList<>();
                for (Analysis.SignedUrl u : found) {
                    items.add(Issues.code(u.url()) + " \u2014 valid for about " + Text.html(Analysis.duration(u.lifetimeSeconds())));
                    needles.add(u.url());
                }
                AuditIssue issue = Issues.issue(ISSUE_LONG_SIGNED,
                        "This response hands out signed file URL(s) whose declared lifetime is longer than the configured limit of "
                                + Text.html(Analysis.duration(max)) + ":" + Issues.ul(items)
                                + "Whoever obtains such a URL can download the file until it expires, without logging in. "
                                + "Use the <b>" + Text.html(MENU) + "</b> action on the upload request to verify that the signature "
                                + "and the expiry are actually enforced.",
                        "Issue signed URLs for the shortest practical lifetime (minutes, not days) and only to the user who is "
                                + "allowed to read the file; generate a fresh URL on each authorized request instead of storing long-lived ones.",
                        "A signed URL is a bearer capability. URLs leak through browser history, Referer headers, logs, shared "
                                + "screenshots and messages; a long lifetime keeps the stored file readable for anyone who finds one.",
                        rr, AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM,
                        Issues.markResponse(rr, needles.toArray(new String[0])));
                return AuditResult.auditResult(List.of(issue));
            } catch (RuntimeException e) {
                errors.incrementAndGet();
                showStats();
                api.logging().logToError(TAB + ": passive check failed for " + rr.request().url() + ": " + e);
                return AuditResult.auditResult();
            }
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue newIssue) {
            // The remaining lifetime changes with time, so one issue per URL is kept regardless of the detail text.
            return java.util.Objects.equals(existing.name(), newIssue.name()) && java.util.Objects.equals(existing.baseUrl(), newIssue.baseUrl())
                    ? ConsolidationAction.KEEP_EXISTING : Issues.consolidate(existing, newIssue);
        }
    }

    static boolean textual(String contentType) {
        if (contentType == null) return true;
        String c = contentType.toLowerCase(Locale.ROOT);
        return c.contains("json") || c.contains("text") || c.contains("html") || c.contains("xml") || c.contains("javascript");
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            List<HttpRequest> uploads = new ArrayList<>();
            for (HttpRequestResponse rr : sel) if (rr != null && filePart(rr.request()) != null) uploads.add(rr.request());
            if (uploads.isEmpty()) return List.of();
            JMenuItem item = new JMenuItem(MENU + " (" + uploads.size() + ")");
            item.addActionListener(e -> {
                // Runs on the EDT: capture every setting here, the worker threads never touch Swing components.
                Settings s = identities == null ? current : settings();
                for (HttpRequest r : uploads) Workers.run(api, pool, () -> new Audit(r, s).run());
            });
            return List.of(item);
        }
    }
}
