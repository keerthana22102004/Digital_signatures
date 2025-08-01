import java.lang.instrument.Instrumentation;
import java.io.PrintWriter;

public class WeakHashAgent {
    public static void premain(String agentArgs, Instrumentation inst) {
        try {
            // Clears old logs
            new PrintWriter("backend/runtime_log.txt").close();
        } catch (Exception e) {
            e.printStackTrace();
        }

        inst.addTransformer(new WeakHashTransformer());
    }
}
