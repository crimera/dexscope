import com.android.tools.smali.baksmali.Adaptors.ClassDefinition;
import com.android.tools.smali.baksmali.BaksmaliOptions;
import com.android.tools.smali.baksmali.formatter.BaksmaliWriter;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import java.io.StringWriter;
import java.util.*;
import java.util.zip.*;

/**
 * Compares the DEX files of two APKs class by class, as baksmali prints them.
 *
 * usage: java -cp dexscope.jar CompareApks.java [--no-debug] EXPECTED ACTUAL [SHOW]
 *
 * --no-debug ignores line numbers and local names. SHOW is how many differing classes to print (default 2).
 */
public class CompareApks {
    static String smali(ClassDef c, boolean debug) throws Exception {
        BaksmaliOptions options = new BaksmaliOptions();
        options.debugInfo = debug;
        StringWriter text = new StringWriter();
        BaksmaliWriter writer = new BaksmaliWriter(text, null);
        new ClassDefinition(options, c).writeTo(writer);
        writer.close();
        return text.toString();
    }

    static Map<String, ClassDef> classes(ZipFile zip, String name) throws Exception {
        Map<String, ClassDef> found = new LinkedHashMap<>();
        ZipEntry entry = zip.getEntry(name);
        if (entry == null) return found;
        byte[] raw = zip.getInputStream(entry).readAllBytes();
        for (ClassDef c : new DexBackedDexFile(null, raw).getClasses()) found.put(c.getType(), c);
        return found;
    }

    static String firstDifference(String a, String b) {
        String[] x = a.split("\n"), y = b.split("\n");
        int i = 0;
        while (i < x.length && i < y.length && x[i].equals(y[i])) i++;
        StringBuilder s = new StringBuilder();
        for (int k = Math.max(0, i - 4); k < i; k++) s.append("      ").append(x[k]).append('\n');
        for (int k = i; k < Math.min(i + 6, x.length); k++) s.append("    - ").append(x[k]).append('\n');
        for (int k = i; k < Math.min(i + 6, y.length); k++) s.append("    + ").append(y[k]).append('\n');
        return s.toString();
    }

    public static void main(String[] raw) throws Exception {
        List<String> args = new ArrayList<>(List.of(raw));
        boolean debug = !args.remove("--no-debug");
        int show = args.size() > 2 ? Integer.parseInt(args.get(2)) : 2;
        ZipFile a = new ZipFile(args.get(0)), b = new ZipFile(args.get(1));
        Set<String> names = new TreeSet<>();
        for (ZipFile z : List.of(a, b))
            z.stream().map(ZipEntry::getName).filter(n -> n.matches("classes\\d*\\.dex")).forEach(names::add);
        int compared = 0;
        Map<String, String> differ = Collections.synchronizedMap(new TreeMap<>());
        for (String name : names) {
            Map<String, ClassDef> x = classes(a, name), y = classes(b, name);
            Set<String> types = new TreeSet<>(x.keySet());
            types.addAll(y.keySet());
            compared += types.size();
            types.parallelStream().forEach(t -> {
                try {
                    if (!x.containsKey(t) || !y.containsKey(t)) differ.put(name + " " + t, "    only in " + (x.containsKey(t) ? "expected" : "actual") + "\n");
                    else {
                        String p = smali(x.get(t), debug), q = smali(y.get(t), debug);
                        if (!p.equals(q)) differ.put(name + " " + t, firstDifference(p, q));
                    }
                } catch (Exception e) { differ.put(name + " " + t, "    " + e + "\n"); }
            });
        }
        differ.entrySet().stream().limit(show).forEach(e -> System.out.print("DIFF " + e.getKey() + "\n" + e.getValue()));
        System.out.println(compared + " classes compared, " + differ.size() + " differ");
        System.exit(differ.isEmpty() && compared > 0 ? 0 : 1);
    }
}
