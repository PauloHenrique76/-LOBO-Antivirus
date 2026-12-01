package br.com.lobo.nativo;
import android.app.Activity;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.os.Bundle;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
public final class MainActivity extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private Button scan;
    private TextView result;
    private int dp(int n) { return Math.round(n * getResources().getDisplayMetrics().density); }
    private TextView text(String value, int size) {
        TextView v = new TextView(this); v.setText(value); v.setTextSize(size); v.setTextColor(Color.WHITE);
        v.setPadding(0, dp(6), 0, dp(6)); return v;
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true); scroll.setBackgroundColor(Color.rgb(15, 25, 29));
        LinearLayout box = new LinearLayout(this); box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20),dp(20),dp(20),dp(20));
        scroll.setOnApplyWindowInsetsListener((v,i) -> {
            box.setPadding(dp(20)+i.getSystemWindowInsetLeft(), dp(20)+i.getSystemWindowInsetTop(), dp(20)+i.getSystemWindowInsetRight(), dp(20)+i.getSystemWindowInsetBottom()); return i;
        });
        scroll.addView(box, new ScrollView.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT));
        box.addView(text("LOBO ANTIVÍRUS 3.0", 25));
        box.addView(text("Versão de desenvolvimento • Motor local SHA-256", 16));
        box.addView(text("Varredura manual de APKs acessíveis. Base experimental de três hashes não validados. Não substitui o Play Protect.", 15));
        scan = new Button(this); scan.setText("INICIAR VARREDURA"); box.addView(scan);
        result = text("Aguardando varredura.\nProteção contínua, firewall e atualização automática ainda não implementados.", 16); box.addView(result);
        scan.setOnClickListener(v -> startScan()); setContentView(scroll);
    }
    private void startScan() {
        scan.setEnabled(false); result.setText("Analisando APKs visíveis ao Android…");
        worker.execute(() -> {
            String report;
            try { report = scanPackages(); } catch (Exception ex) { report = "Falha na varredura. Nenhum resultado conclusivo foi produzido."; }
            final String completed = report;
            runOnUiThread(() -> { if (!isFinishing() && !isDestroyed()) { result.setText(completed); scan.setEnabled(true); } });
        });
    }
    private String scanPackages() {
        PackageManager pm = getPackageManager();
        List<ApplicationInfo> apps = pm.getInstalledApplications(0);
        int read=0, unread=0, hits=0;
        StringBuilder findings = new StringBuilder();
        for (ApplicationInfo app : apps) {
            if (Thread.currentThread().isInterrupted()) return "Varredura interrompida.";
            List<String> paths = new ArrayList<>(); paths.add(app.sourceDir);
            if (app.splitSourceDirs != null) for (String path : app.splitSourceDirs) paths.add(path);
            for (String path : paths) {
                if (path == null) { unread++; continue; }
                try (InputStream in = new FileInputStream(path)) {
                    String hash = HashScanner.sha256(in); read++;
                    if (HashScanner.matches(hash)) { hits++; findings.append("\n• ").append(app.packageName).append("\n  SHA-256: ").append(hash); }
                } catch (Exception ex) { unread++; }
            }
        }
        return "Aplicativos visíveis: " + apps.size() + "\nAPKs lidos: " + read + "\nNão lidos: " + unread + "\nCorrespondências experimentais: " + hits + findings + "\n\nNenhuma correspondência não comprova segurança. Confirme qualquer suspeita com uma ferramenta confiável. Arquivos pessoais e dados privados não são examinados.";
    }
    @Override protected void onDestroy() { worker.shutdownNow(); super.onDestroy(); }
}
