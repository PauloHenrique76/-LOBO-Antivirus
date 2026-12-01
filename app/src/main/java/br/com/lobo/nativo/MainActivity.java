package br.com.lobo.nativo;
import android.app.Activity;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.os.Bundle;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.ProgressBar;
import android.content.res.ColorStateList;
import android.view.Gravity;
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
    private ProgressBar progress;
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
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.lobo_foreground);
        logo.setBackgroundColor(Color.rgb(7,25,35));
        logo.setContentDescription("Escudo do LOBO Antivírus");
        LinearLayout.LayoutParams logoParams = new LinearLayout.LayoutParams(dp(144), dp(144));
        logoParams.gravity = Gravity.CENTER_HORIZONTAL;
        box.addView(logo, logoParams);
        TextView title = text("LOBO ANTIVÍRUS 3.0", 25); title.setGravity(Gravity.CENTER); box.addView(title);
        box.addView(text("Motor local SHA-256 • Varredura manual", 16));
        box.addView(text("Varredura manual de APKs acessíveis. Base experimental de três hashes não validados. Não substitui o Play Protect.", 15));
        scan = new Button(this); scan.setText("INICIAR VARREDURA");
        scan.setTextColor(Color.WHITE);
        scan.setBackgroundTintList(ColorStateList.valueOf(Color.rgb(0,105,76)));
        box.addView(scan);
        progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progress.setMax(100); progress.setProgress(0); progress.setVisibility(android.view.View.GONE);
        progress.setProgressTintList(ColorStateList.valueOf(Color.rgb(40,229,161)));
        box.addView(progress);
        result = text("Aguardando varredura.\nProteção contínua, firewall e atualização automática ainda não implementados.", 16); box.addView(result);
        scan.setOnClickListener(v -> startScan()); setContentView(scroll);
    }
    private void startScan() {
        scan.setEnabled(false); progress.setProgress(0); progress.setVisibility(android.view.View.VISIBLE); result.setText("Analisando APKs visíveis ao Android…");
        worker.execute(() -> {
            String report;
            try { report = scanPackages(); } catch (Exception ex) { report = "Falha na varredura. Nenhum resultado conclusivo foi produzido."; }
            final String completed = report;
            runOnUiThread(() -> { if (!isFinishing() && !isDestroyed()) { result.setText(completed); progress.setVisibility(android.view.View.GONE); scan.setEnabled(true); } });
        });
    }
    private String scanPackages() {
        PackageManager pm = getPackageManager();
        List<ApplicationInfo> apps = pm.getInstalledApplications(0);
        int read=0, unread=0, hits=0, processed=0;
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
            final int done = ++processed;
            final int total = apps.size();
            runOnUiThread(() -> {
                if (!isFinishing() && !isDestroyed()) {
                    progress.setProgress(total == 0 ? 100 : done * 100 / total);
                    result.setText("Varredura em andamento: " + done + " de " + total + " aplicativos.");
                }
            });
        }
        return "Aplicativos visíveis: " + apps.size() + "\nAPKs lidos: " + read + "\nNão lidos: " + unread + "\nCorrespondências experimentais: " + hits + findings + "\n\nNenhuma correspondência não comprova segurança. Confirme qualquer suspeita com uma ferramenta confiável. Arquivos pessoais e dados privados não são examinados.";
    }
    @Override protected void onDestroy() { worker.shutdownNow(); super.onDestroy(); }
}
