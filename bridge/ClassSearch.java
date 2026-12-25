package bridge;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.*;
import java.util.stream.Collectors;

import generic.jar.ResourceFile;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.util.classfinder.ClassFileInfo;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitorAdapter;

/** Ghidra's class search, remembered. Matching the name of every class in
 *  Ghidra's jars against the names of its extension points takes a quarter
 *  of the bridge's start, for the same answer each time. The
 *  answer is kept beside the compiled bridge, with the size and the time of
 *  every jar and manifest it came from; when one differs, Ghidra searches.
 *  There is one for each class path: two users' settings, or the same with
 *  and without a plugin, share the bridge but not the answer. */
public final class ClassSearch {
    private static final String KEPT = "extension-points-";
    /** The answers kept: more than anybody has setups. */
    private static final int MOST = 4;

    private final Path module;
    /** What the answer depends on; null when it isn't to be kept. */
    private String from;
    private boolean recalled;

    /** `module`: the folder the compiled bridge runs from. */
    ClassSearch(Path module) {
        this.module = module;
    }

    /** A headless configuration that takes the answer when it is kept. */
    ApplicationConfiguration configuration() {
        var c = new HeadlessGhidraApplicationConfiguration();
        // What it says just before the search: logging is up, and the class
        // path has the user's own plugins too. (Earlier, loading the
        // searcher would start log4j without Ghidra's settings.)
        c.setTaskMonitor(new TaskMonitorAdapter() {
            @Override public void setMessage(String m) {
                if (from == null && m.startsWith("Performing class searching")) recall();
            }
        });
        return c;
    }

    /** Where the answer for `from` is, by its hash: two may have the same,
     *  so the file starts with `from` itself. */
    private Path kept() {
        return module.resolve(KEPT + Integer.toHexString(from.hashCode()));
    }

    private void recall() {
        try {
            from = sources();
            if (from == null || !Files.isRegularFile(kept())) return;
            List<String> lines = Files.readAllLines(kept());
            if (lines.isEmpty() || !lines.getFirst().equals(from)) return;
            Map<String, Set<ClassFileInfo>> found = new HashMap<>();
            for (String l : lines.subList(1, lines.size())) {
                String[] f = l.split("\t", -1);
                found.computeIfAbsent(f[2], k -> new HashSet<>()).add(new ClassFileInfo(f[0], f[1], f[2], f[3]));
            }
            Field map = field("extensionPointSuffixToInfoMap"), done = field("hasSearched");
            map.set(null, found);
            done.setBoolean(null, true);
            recalled = true;
        } catch (IOException | ReflectiveOperationException | RuntimeException e) {
            System.err.println("bridge: Ghidra searches its classes itself: " + e);
        }
    }

    private static Field field(String name) throws ReflectiveOperationException {
        Field f = ClassSearcher.class.getDeclaredField(name);
        f.setAccessible(true);
        return f;
    }

    /** Keep what Ghidra found, for the next start. */
    void keep() {
        if (recalled || from == null) return;
        try {
            String text = ClassSearcher.getExtensionPointInfo().stream()
                .map(i -> String.join("\t", i.path(), i.name(), i.suffix(), i.module()))
                .sorted().collect(Collectors.joining("\n", from + "\n", "\n"));
            // Whole or not at all: other bridges start from this folder too.
            Path part = Files.createTempFile(module, "part", null);
            Files.writeString(part, text);
            Files.move(part, kept(), StandardCopyOption.ATOMIC_MOVE);
            prune();
        } catch (IOException e) {
            System.err.println("bridge: the class search isn't kept: " + e);
        }
    }

    /** Drop the oldest answers: a plugin built again has a new one. */
    private void prune() throws IOException {
        File[] all = module.toFile().listFiles((dir, name) -> name.startsWith(KEPT));
        if (all == null || all.length <= MOST) return;
        Arrays.sort(all, Comparator.comparingLong(File::lastModified).reversed());
        for (File old : Arrays.asList(all).subList(MOST, all.length)) Files.deleteIfExists(old.toPath());
    }

    /** The files of the class path and the modules' manifests, each with
     *  its size and time; null when they are too many to look at. */
    private String sources() throws IOException {
        StringBuilder b = new StringBuilder();
        for (String key : List.of("java.class.path", "java.class.path.ext")) {
            for (String p : System.getProperty(key, "").split(File.pathSeparator)) {
                if (p.isEmpty()) continue;
                File f = new File(p);
                if (!f.isDirectory()) {
                    stamp(b, f);
                } else if (f.toPath().startsWith(module)) {
                    b.append(p).append('|'); // named for what is in it
                } else {
                    // Ghidra/patch, which a user may put classes in
                    List<Path> in;
                    try (var walk = Files.walk(f.toPath())) {
                        in = walk.limit(1001).sorted().toList();
                    }
                    if (in.size() > 1000) return null;
                    for (Path x : in) stamp(b, x.toFile());
                }
            }
        }
        for (ResourceFile m : Application.getModuleRootDirectories()) {
            File f = new ResourceFile(m, "data/ExtensionPoint.manifest").getFile(false);
            if (f != null) stamp(b, f);
        }
        return b.toString();
    }

    private static void stamp(StringBuilder b, File f) {
        b.append(f.getPath()).append(' ').append(f.length()).append(' ').append(f.lastModified()).append('|');
    }
}
