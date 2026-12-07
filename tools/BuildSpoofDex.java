import brut.androlib.ApkBuilder;
import brut.androlib.Config;
import brut.directory.ExtFile;
import java.io.File;
/**
 * Batch smali->DEX assembler: compiles every requested smali directory in a
 * single JVM invocation. Usage:
 *   BuildSpoofDex <decode> <api> <smaliDir> <member> [<smaliDir> <member>...]
 */
public class BuildSpoofDex {
  public static void main(String[] a) throws Exception {
    if (a.length < 4 || (a.length - 2) % 2 != 0)
      throw new IllegalArgumentException("usage: BuildSpoofDex <decode> <api> <smaliDir> <member> [...]");
    Config c = new Config();
    c.mApiLevel = Integer.parseInt(a[1]);
    ExtFile root = new ExtFile(new File(a[0]));
    ApkBuilder b = new ApkBuilder(root, c);
    for (int i = 2; i < a.length; i += 2) {
      b.buildSourcesSmali(root, a[i], a[i + 1]);
      System.out.println("built " + new File(new File(a[0]), a[i + 1]));
    }
  }
}
