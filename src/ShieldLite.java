import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.regex.*;
import java.util.stream.*;

/**
 * ShieldLite - starter malware & phishing scanner (JDK 11+, no dependencies).
 *
 * Run directly:  java ShieldLite.java scan ~/Downloads --quarantine
 * Or compile:    javac ShieldLite.java && java ShieldLite url "http://paypal-login.xyz"
 *
 * Commands: scan <path> [--quarantine] [--yes] | url <link> | text <file|-> |
 *           list | restore <id> | purge | addhash <sha256>
 */
public class ShieldLite {
    static final Path HOME = Paths.get(System.getProperty("user.home"), ".shieldlite");
    static final Path QDIR = HOME.resolve("quarantine");
    static final Path MANIFEST = QDIR.resolve("manifest.tsv");   // id \t time \t score \t original path
    static final Path HASH_DB = HOME.resolve("bad_hashes.txt");  // one SHA-256 per line

    static final Set<String> RISKY = Set.of(".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jse",
            ".ps1", ".jar", ".com", ".pif", ".lnk", ".msi", ".hta");
    static final Set<String> DOCS = Set.of(".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png",
            ".txt", ".mp3", ".mp4");
    static final Set<String> PE_EXT = Set.of(".exe", ".dll", ".scr", ".sys", ".com", ".msi");
    static final List<String> SUSPICIOUS = List.of("powershell -enc", "frombase64string",
            "wscript.shell", "cmd.exe /c", "invoke-expression", "downloadstring",
            "createremotethread", "virtualallocex");

    static final Map<String, String> BRANDS = new LinkedHashMap<>();
    static {
        BRANDS.put("paypal", "paypal.com"); BRANDS.put("google", "google.com");
        BRANDS.put("microsoft", "microsoft.com"); BRANDS.put("facebook", "facebook.com");
        BRANDS.put("apple", "apple.com"); BRANDS.put("amazon", "amazon.com");
        BRANDS.put("netflix", "netflix.com"); BRANDS.put("gcash", "gcash.com");
        BRANDS.put("bdo", "bdo.com.ph"); BRANDS.put("bpi", "bpi.com.ph");
    }
    static final Set<String> BAD_TLDS = Set.of("zip", "top", "xyz", "click", "tk", "gq", "ml", "cf", "work", "rest");
    static final Set<String> SHORTENERS = Set.of("bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy");
    static final List<String> KEYWORDS = List.of("login", "verify", "secure", "account", "update",
            "password", "confirm", "wallet", "bank");
    static final List<String> URGENCY = List.of("urgent", "immediately", "within 24 hours",
            "account suspended", "verify your", "confirm your identity", "unusual activity",
            "click here", "you have won", "final notice");

    static final BufferedReader IN = new BufferedReader(new InputStreamReader(System.in));

    // ---------- result holder ----------
    static class Result {
        String target, hash; int score = 0; List<String> why = new ArrayList<>();
        Result(String target, String hash) { this.target = target; this.hash = hash; }
        void add(int pts, String reason) { score += pts; why.add(reason); }
        Result cap() { score = Math.min(score, 100); return this; }
    }

    static String verdict(int s) { return s >= 80 ? "MALICIOUS" : s >= 40 ? "SUSPICIOUS" : "clean"; }

    // ---------- helpers ----------
    static String sha256(Path p) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = Files.newInputStream(p)) {
            byte[] buf = new byte[1 << 20]; int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
        }
        StringBuilder sb = new StringBuilder();
        for (byte b : md.digest()) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    static double entropy(byte[] b) {
        if (b.length == 0) return 0;
        int[] c = new int[256];
        for (byte x : b) c[x & 0xff]++;
        double e = 0;
        for (int v : c) if (v > 0) { double q = (double) v / b.length; e -= q * Math.log(q) / Math.log(2); }
        return e;
    }

    static Set<String> loadHashes() throws IOException {
        Set<String> s = new HashSet<>();
        if (Files.exists(HASH_DB))
            for (String l : Files.readAllLines(HASH_DB)) {
                l = l.trim();
                if (!l.isEmpty() && !l.startsWith("#")) s.add(l.split("\\s+")[0].toLowerCase());
            }
        return s;
    }

    static List<String> suffixes(String name) {
        List<String> out = new ArrayList<>();
        String n = name.startsWith(".") ? name.substring(1) : name;
        String[] parts = n.split("\\.");
        for (int i = 1; i < parts.length; i++) out.add("." + parts[i]);
        return out;
    }

    // ---------- file scanning ----------
    static Result scanFile(Path p, Set<String> bad) {
        String digest; byte[] head;
        try {
            digest = sha256(p);
            try (InputStream in = Files.newInputStream(p)) { head = in.readNBytes(262144); }
        } catch (Exception e) {
            Result r = new Result(p.toString(), null);
            r.why.add("unreadable (" + e.getClass().getSimpleName() + ")");
            return r;
        }
        Result r = new Result(p.toString(), digest);
        if (bad.contains(digest)) { r.add(100, "matches known-bad hash"); return r; }

        List<String> suf = suffixes(p.getFileName().toString().toLowerCase());
        String ext = suf.isEmpty() ? "" : suf.get(suf.size() - 1);
        boolean mz = head.length > 1 && head[0] == 'M' && head[1] == 'Z';

        if (suf.size() >= 2 && RISKY.contains(ext) && DOCS.contains(suf.get(suf.size() - 2)))
            r.add(50, "double extension disguise (" + suf.get(suf.size() - 2) + ext + ")");
        else if (RISKY.contains(ext))
            r.add(10, "executable/script type (" + ext + ")");
        if (mz && !PE_EXT.contains(ext))
            r.add(40, "Windows executable hidden under a non-executable extension");

        String text = new String(head, StandardCharsets.ISO_8859_1).toLowerCase();
        List<String> hits = SUSPICIOUS.stream().filter(text::contains).collect(Collectors.toList());
        if (!hits.isEmpty())
            r.add(Math.min(45, 15 * hits.size()), "suspicious strings: " + String.join(", ", hits));
        if ((RISKY.contains(ext) || mz) && entropy(head) > 7.5)
            r.add(20, "high entropy (possibly packed/encrypted)");
        return r.cap();
    }

    static List<Path> walk(Path target) throws IOException {
        List<Path> files = new ArrayList<>();
        if (Files.isRegularFile(target)) { files.add(target); return files; }
        Files.walkFileTree(target, new SimpleFileVisitor<Path>() {
            @Override public FileVisitResult preVisitDirectory(Path d, BasicFileAttributes a) {
                return d.equals(QDIR) ? FileVisitResult.SKIP_SUBTREE : FileVisitResult.CONTINUE;
            }
            @Override public FileVisitResult visitFile(Path f, BasicFileAttributes a) {
                if (a.isRegularFile() && !a.isSymbolicLink()) files.add(f);
                return FileVisitResult.CONTINUE;
            }
            @Override public FileVisitResult visitFileFailed(Path f, IOException e) {
                return FileVisitResult.CONTINUE;
            }
        });
        return files;
    }

    static String quarantine(Result r) throws IOException {
        Files.createDirectories(QDIR);
        String id = r.hash.substring(0, 12);
        Path dest = QDIR.resolve(id + ".quar");
        Files.move(Paths.get(r.target), dest, StandardCopyOption.REPLACE_EXISTING);
        try { Files.setPosixFilePermissions(dest, PosixFilePermissions.fromString("rw-------")); }
        catch (Exception ignored) { /* non-POSIX filesystem */ }
        String when = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date());
        Files.write(MANIFEST, (id + "\t" + when + "\t" + r.score + "\t" + r.target + "\n")
                .getBytes(StandardCharsets.UTF_8), StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        return id;
    }

    static void cmdScan(String[] a) throws Exception {
        if (a.length < 2) usage();
        List<String> flags = Arrays.asList(a);
        boolean q = flags.contains("--quarantine"), yes = flags.contains("--yes");
        Set<String> bad = loadHashes();
        List<Result> flagged = new ArrayList<>();
        int total = 0;
        for (Path p : walk(Paths.get(a[1]).toAbsolutePath())) {
            total++;
            Result r = scanFile(p, bad);
            if (r.score >= 40) {
                flagged.add(r);
                System.out.println("[" + verdict(r.score) + " " + r.score + "] " + r.target);
                for (String w : r.why) System.out.println("    - " + w);
            }
        }
        System.out.println("\nScanned " + total + " files, " + flagged.size() + " flagged.");
        if (q) for (Result r : flagged) {
            boolean ok = yes;
            if (!ok) { System.out.print("Quarantine " + r.target + "? [y/N] "); String s = IN.readLine(); ok = s != null && s.equalsIgnoreCase("y"); }
            if (ok) System.out.println("  quarantined as " + quarantine(r));
        }
    }

    // ---------- phishing ----------
    static Result analyzeUrl(String url) {
        String u = url.trim();
        Result r = new Result(u, null);
        URI p;
        try { p = new URI(u.contains("://") ? u : "http://" + u); }
        catch (Exception e) { r.add(20, "malformed URL"); return r; }
        String host = p.getHost() == null ? "" : p.getHost().toLowerCase();
        String auth = p.getRawAuthority() == null ? "" : p.getRawAuthority();
        String path = p.getRawPath() == null ? "" : p.getRawPath();
        String tld = host.contains(".") ? host.substring(host.lastIndexOf('.') + 1) : "";

        if (host.matches("\\d{1,3}(\\.\\d{1,3}){3}")) r.add(30, "IP address instead of a domain");
        if (auth.contains("@")) r.add(25, "'@' in address hides the real destination");
        if (host.contains("xn--")) r.add(25, "punycode domain (possible lookalike characters)");
        if (host.chars().filter(c -> c == '.').count() >= 4) r.add(15, "unusually many subdomains");
        if (!"https".equalsIgnoreCase(p.getScheme())) r.add(10, "not HTTPS");
        if (u.length() > 75) r.add(10, "very long URL");
        if (BAD_TLDS.contains(tld)) r.add(15, "high-abuse top-level domain");
        if (SHORTENERS.contains(host)) r.add(15, "link shortener hides the destination");
        String hp = (host + path).toLowerCase();
        List<String> kw = KEYWORDS.stream().filter(hp::contains).collect(Collectors.toList());
        if (!kw.isEmpty()) r.add(Math.min(30, 10 * kw.size()), "bait keywords: " + String.join(", ", kw));
        for (Map.Entry<String, String> b : BRANDS.entrySet()) {
            String real = b.getValue();
            if (host.contains(b.getKey()) && !(host.equals(real) || host.endsWith("." + real))) {
                r.add(40, "impersonates '" + b.getKey() + "' (real domain is " + real + ")");
                break;
            }
        }
        return r.cap();
    }

    static void cmdUrl(String[] a) {
        if (a.length < 2) usage();
        Result r = analyzeUrl(a[1]);
        System.out.println("Phishing risk " + r.score + "/100 -> "
                + (r.score >= 60 ? "LIKELY PHISHING" : r.score >= 30 ? "SUSPICIOUS" : "no strong signs"));
        for (String w : r.why) System.out.println("  - " + w);
        System.out.println("Heuristics only. Never enter credentials from an unexpected link.");
    }

    static void cmdText(String[] a) throws IOException {
        if (a.length < 2) usage();
        String text = a[1].equals("-")
                ? new String(System.in.readAllBytes(), StandardCharsets.UTF_8)
                : new String(Files.readAllBytes(Paths.get(a[1])), StandardCharsets.UTF_8);
        String low = text.toLowerCase();
        List<String> hits = URGENCY.stream().filter(low::contains).collect(Collectors.toList());
        System.out.println("Pressure phrases: " + (hits.isEmpty() ? "none" : String.join(", ", hits)));
        Matcher m = Pattern.compile("https?://[^\\s<>\"')]+").matcher(text);
        Set<String> seen = new LinkedHashSet<>();
        while (m.find()) seen.add(m.group());
        for (String url : seen) {
            Result r = analyzeUrl(url);
            System.out.println("\n" + url + "\n  risk " + r.score + "/100 " + String.join("; ", r.why));
        }
        if (hits.size() >= 2) System.out.println("\nMessage uses several pressure tactics typical of phishing.");
    }

    // ---------- quarantine management ----------
    static List<String> manifest() throws IOException {
        return Files.exists(MANIFEST) ? Files.readAllLines(MANIFEST) : new ArrayList<>();
    }

    static void cmdList() throws IOException {
        for (String l : manifest()) {
            String[] f = l.split("\t", 4);
            if (f.length == 4) System.out.println(f[0] + "  " + f[1] + "  score " + f[2] + "  " + f[3]);
        }
    }

    static void cmdRestore(String[] a) throws IOException {
        if (a.length < 2) usage();
        List<String> lines = manifest();
        String hit = lines.stream().filter(l -> l.startsWith(a[1] + "\t")).findFirst().orElse(null);
        if (hit == null) { System.out.println("No such id."); return; }
        Path orig = Paths.get(hit.split("\t", 4)[3]);
        if (Files.exists(orig)) { System.out.println(orig + " already exists; not overwriting."); return; }
        if (orig.getParent() != null) Files.createDirectories(orig.getParent());
        Files.move(QDIR.resolve(a[1] + ".quar"), orig);
        lines.remove(hit);
        Files.write(MANIFEST, lines, StandardCharsets.UTF_8);
        System.out.println("Restored " + orig);
    }

    static void cmdPurge() throws IOException {
        System.out.print("Permanently delete everything in quarantine? Type DELETE: ");
        if (!"DELETE".equals(IN.readLine())) return;
        if (Files.isDirectory(QDIR))
            try (Stream<Path> s = Files.list(QDIR)) {
                for (Path f : s.filter(f -> f.toString().endsWith(".quar")).collect(Collectors.toList())) Files.delete(f);
            }
        Files.deleteIfExists(MANIFEST);
        System.out.println("Quarantine emptied.");
    }

    static void cmdAddHash(String[] a) throws IOException {
        if (a.length < 2) usage();
        Files.createDirectories(HOME);
        Files.write(HASH_DB, (a[1].toLowerCase() + "\n").getBytes(StandardCharsets.UTF_8),
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }

    static void usage() {
        System.out.println("Usage: java ShieldLite.java scan <path> [--quarantine] [--yes]\n"
                + "       url <link> | text <file|-> | list | restore <id> | purge | addhash <sha256>");
        System.exit(1);
    }

    public static void main(String[] a) throws Exception {
        if (a.length == 0) usage();
        switch (a[0]) {
            case "scan": cmdScan(a); break;
            case "url": cmdUrl(a); break;
            case "text": cmdText(a); break;
            case "list": cmdList(); break;
            case "restore": cmdRestore(a); break;
            case "purge": cmdPurge(); break;
            case "addhash": cmdAddHash(a); break;
            default: usage();
        }
    }
}
