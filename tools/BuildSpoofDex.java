import brut.androlib.ApkBuilder;
import brut.androlib.Config;
import brut.directory.ExtFile;
import java.io.File;
public class BuildSpoofDex {
  public static void main(String[] a) throws Exception {
    Config c = new Config();
    c.mApiLevel = Integer.parseInt(a[2]);
    new ApkBuilder(new ExtFile(new File(a[0])), c).buildSourcesSmali(new File(a[0]), a[1], a[3]);
    System.out.println("built " + new File(new File(a[0]), a[3]));
  }
}
