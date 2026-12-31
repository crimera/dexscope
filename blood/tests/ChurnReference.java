import app.dexscope.analysis.*;
import java.nio.file.*;
import java.util.*;

/**
 * Runs the Kotlin churn or hook-diff, the reference for the Blood port.
 *
 * usage: java -cp dexscope.jar ChurnReference.java churn IN OUT MAP SEED MODES SCOPES [TOUCHED_FROM] [REPACK_TO]
 *        java -cp dexscope.jar ChurnReference.java hook-diff BASELINE CHURNED MAP PREFIX EXCLUDES LIMIT
 *
 * MODES, SCOPES, and EXCLUDES are comma-separated; "-" leaves an argument out. Prints the JSON result
 * on the first line and the compact text after it.
 */
public class ChurnReference {
    static String opt(String[] a, int i) { return a.length > i && !a[i].equals("-") ? a[i] : null; }
    static List<String> list(String s) { return s == null ? List.of() : List.of(s.split(",")); }

    public static void main(String[] a) throws Exception {
        ApkPathResolver paths = new ApkPathResolver(Path.of("").toAbsolutePath());
        Map<String, Object> json;
        String text;
        if (a[0].equals("churn")) {
            ChurnApk.Result r = new ChurnApk(paths).churn(new ChurnApk.Request(a[1], a[2],
                ChurnApk.Mode.Companion.parseAll(list(a[5])), list(opt(a, 6)), Long.parseLong(a[4]), opt(a, 8), opt(a, 3), opt(a, 7)));
            json = r.toStructuredContent();
            text = r.toCompact();
        } else {
            HookDiff.Result r = new HookDiff(paths).diff(new HookDiff.Request(a[1], a[2], a[3], a[4], list(opt(a, 5)), Integer.parseInt(a[6])));
            json = r.toStructuredContent();
            text = r.toCompact();
        }
        System.out.println(new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(json));
        System.out.println(text);
    }
}
