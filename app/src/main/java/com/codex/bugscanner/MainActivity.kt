package com.codex.bugscanner

import android.app.Activity
import android.app.AlertDialog
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.*
import android.content.ClipboardManager
import android.content.ClipData
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread
import kotlin.math.roundToInt

class MainActivity : Activity() {
    private val prefs by lazy { getSharedPreferences("scanner_settings", MODE_PRIVATE) }
    private lateinit var root: LinearLayout
    private lateinit var targets: EditText
    private lateinit var output: TextView
    private lateinit var status: TextView
    private lateinit var scanButton: Button
    private val methods = linkedMapOf("TCP" to true, "TLS/SNI" to true, "HTTP" to true, "WebSocket" to false)
    private val executor = java.util.concurrent.Executors.newFixedThreadPool(12)
    private val resultRows = java.util.Collections.synchronizedList(mutableListOf<Pair<String, Boolean>>())

    private fun pref(key: String, default: String) = prefs.getString(key, default) ?: default
    private fun dp(v: Int) = (v * resources.displayMetrics.density).roundToInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = android.graphics.Color.rgb(12, 18, 32)
        window.navigationBarColor = android.graphics.Color.rgb(12, 18, 32)
        buildUi()
    }

    private fun buildUi() {
        val scroll = ScrollView(this)
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(24))
            setBackgroundColor(android.graphics.Color.rgb(12, 18, 32))
        }
        scroll.addView(root)
        setContentView(scroll)

        root.addView(TextView(this).apply {
            text = "◉  BUGSCANNER PRO"
            textSize = 24f; setTextColor(0xFF22D3EE.toInt()); typeface = android.graphics.Typeface.DEFAULT_BOLD
        })
        root.addView(TextView(this).apply {
            text = "Network diagnostics • Authorized targets only"
            textSize = 12f; setTextColor(0xFF9CA3AF.toInt())
            setPadding(0, dp(4), 0, dp(16))
        })
        val settings = makeButton("⚙  Pengaturan") { showSettings() }
        root.addView(settings, fullWidth())
        root.addView(section("TARGET DOMAIN / IP (satu per baris)"))
        targets = EditText(this).apply {
            minLines = 5; gravity = Gravity.TOP; textSize = 14f
            hint = "example.com\n192.0.2.10"
            setHintTextColor(0xFF64748B.toInt()); setTextColor(0xFFE5E7EB.toInt())
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(0xFF1E293B.toInt())
        }
        targets.setText(pref("ssh_domain", "d37bawnvqx75hf.cloudfront.net"))
        root.addView(targets, fullWidth())
        root.addView(section("METODE DIAGNOSTIK"))
        methods.forEach { (name, enabled) ->
            val cb = CheckBox(this).apply {
                text = name; isChecked = enabled; setTextColor(0xFFE5E7EB.toInt())
                buttonTintList = android.content.res.ColorStateList.valueOf(0xFF22D3EE.toInt())
                setOnCheckedChangeListener { _, checked -> methods[name] = checked }
            }
            root.addView(cb)
        }
        scanButton = makeButton("▶  MULAI SCAN") { startScan() }
        root.addView(scanButton, fullWidth())
        status = section("Status: siap")
        root.addView(status)
        output = TextView(this).apply {
            textSize = 13f; setTextColor(0xFFD1D5DB.toInt())
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(0xFF111C2E.toInt())
            text = "Hasil pemeriksaan akan tampil di sini.\nGunakan hanya pada domain/server yang kamu miliki atau punya izin untuk diuji."
        }
        root.addView(output, fullWidth())
        root.addView(makeButton("📋  Salin hasil aktif") { copyActiveResults() }, fullWidth())
        root.addView(makeButton("💾  Simpan hasil TXT") { saveResults() }, fullWidth())
    }

    private fun section(text: String) = TextView(this).apply {
        this.text = text; textSize = 13f; setTextColor(0xFF22D3EE.toInt())
        typeface = android.graphics.Typeface.DEFAULT_BOLD
        setPadding(0, dp(18), 0, dp(8))
    }

    private fun makeButton(label: String, action: () -> Unit) = Button(this).apply {
        text = label; setOnClickListener { action() }
    }
    private fun fullWidth() = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(8) }

    private fun showSettings() {
        val fields = listOf(
            "ssh_domain" to "SSH Domain (target default)", "bridge" to "Bridge Host (catatan konfigurasi)",
            "sni" to "SNI Hostname", "port" to "TCP Port", "ssl_port" to "TLS Port",
            "timeout" to "Timeout (detik)", "retry" to "Retry", "threads" to "Threads (maks 32)",
            "user_agent" to "User-Agent"
        )
        val defaults = mapOf(
            "ssh_domain" to "d37bawnvqx75hf.cloudfront.net",
            "bridge" to "sg-1.stunnel.cc",
            "sni" to "sg-1.stunnel.cc",
            "port" to "80",
            "ssl_port" to "443",
            "timeout" to "5",
            "retry" to "1",
            "threads" to "12",
            "user_agent" to "BugScannerPro/1.0"
        )
        val container = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(8), dp(20), 0) }
        val inputs = mutableMapOf<String, EditText>()
        fields.forEach { (key, label) ->
            container.addView(TextView(this).apply { text = label; textSize = 12f })
            val e = EditText(this).apply { textSize = 14f; setSingleLine(true); setText(pref(key, defaults[key] ?: "")) }
            container.addView(e, fullWidth()); inputs[key] = e
        }
        val sc = ScrollView(this); sc.addView(container)
        AlertDialog.Builder(this).setTitle("Pengaturan koneksi").setView(sc)
            .setNegativeButton("Batal", null)
            .setPositiveButton("Simpan") { _, _ ->
                inputs.forEach { (key, value) -> prefs.edit().putString(key, value.text.toString().trim()).apply() }
                Toast.makeText(this, "Pengaturan tersimpan di perangkat", Toast.LENGTH_SHORT).show()
            }.show()
    }

    private fun startScan() {
        val list = targets.text.toString().lines().map { it.trim().substringBefore(",") }.filter { it.isNotBlank() }.distinct()
        val selected = methods.filterValues { it }.keys.toList()
        if (list.isEmpty() || selected.isEmpty()) { Toast.makeText(this, "Isi target dan pilih metode", Toast.LENGTH_SHORT).show(); return }
        val port = pref("port", "80").toIntOrNull() ?: 80
        val tlsPort = pref("ssl_port", "443").toIntOrNull() ?: 443
        val timeout = ((pref("timeout", "5").toDoubleOrNull() ?: 5.0).coerceIn(1.0, 20.0) * 1000).toInt()
        val retries = (pref("retry", "1").toIntOrNull() ?: 1).coerceIn(1, 3)
        val threads = (pref("threads", "12").toIntOrNull() ?: 12).coerceIn(1, 32)
        scanButton.isEnabled = false
        status.text = "Status: menjalankan ${list.size * selected.size} pemeriksaan…"
        output.text = ""
        resultRows.clear()
        val pool = java.util.concurrent.Executors.newFixedThreadPool(threads)
        val lines = java.util.Collections.synchronizedList(mutableListOf<String>())
        val total = list.size * selected.size
        val done = java.util.concurrent.atomic.AtomicInteger(0)
        list.forEach { host -> selected.forEach { method ->
            pool.submit {
                val result = runCatching {
                    var last = "ERROR"
                    var latency = 0L
                    for (attempt in 0 until retries) {
                        val started = System.nanoTime()
                        last = when (method) {
                            "TCP" -> tcpCheck(host, port, timeout)
                            "TLS/SNI" -> tlsCheck(host, tlsPort, timeout, pref("sni", "").ifBlank { host })
                            "HTTP" -> httpCheck(host, port, timeout)
                            "WebSocket" -> wsCheck(host, tlsPort, timeout, pref("sni", "").ifBlank { host })
                            else -> "SKIPPED"
                        }
                        latency = (System.nanoTime() - started) / 1_000_000
                        if (last.startsWith("ACTIVE")) break
                    }
                    "$host | $method | $last | ${latency}ms"
                }.getOrElse { "$host | $method | ERROR:${it.javaClass.simpleName}" }
                val isActiveDiagnostic = result.contains("| ACTIVE TCP") ||
                    result.contains("| ACTIVE TLS") || result.contains("| ACTIVE WS")
                resultRows.add(result to isActiveDiagnostic)
                lines.add(result)
                val n = done.incrementAndGet()
                runOnUiThread {
                    renderResults()
                    status.text = "Status: $n / $total selesai"
                    if (n == total) {
                        scanButton.isEnabled = true
                        val activeCount = resultRows.count { it.second }
                        status.text = "Selesai: $total pemeriksaan • ACTIVE koneksi: $activeCount"
                        pool.shutdown()
                    }
                }
            }
        } }
    }

    private fun tcpCheck(host: String, port: Int, timeout: Int): String {
        Socket().use { it.connect(InetSocketAddress(host, port), timeout) }
        return "ACTIVE TCP"
    }

    private fun tlsCheck(host: String, port: Int, timeout: Int, sni: String): String {
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        factory.createSocket().use { raw ->
            raw.connect(InetSocketAddress(host, port), timeout)
            (raw as SSLSocket).apply {
                soTimeout = timeout
                sslParameters = sslParameters.apply { serverNames = listOf(SNIHostName(sni)) }
                startHandshake()
            }
        }
        return "ACTIVE TLS"
    }

    private fun httpCheck(host: String, port: Int, timeout: Int): String {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), timeout)
            socket.soTimeout = timeout
            val req = "GET / HTTP/1.1\r\nHost: $host\r\nUser-Agent: ${pref("user_agent", "BugScannerPro/1.0")}\r\nConnection: close\r\n\r\n"
            socket.getOutputStream().write(req.toByteArray())
            socket.getOutputStream().flush()
            val statusLine = socket.getInputStream().bufferedReader().readLine() ?: return "NO RESPONSE"
            return classifyHttpStatus(statusLine)
        }
    }

    private fun wsCheck(host: String, port: Int, timeout: Int, sni: String): String {
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        factory.createSocket().use { raw ->
            raw.connect(InetSocketAddress(host, port), timeout)
            (raw as SSLSocket).apply {
                soTimeout = timeout
                sslParameters = sslParameters.apply { serverNames = listOf(SNIHostName(sni)) }
                startHandshake()
                val key = android.util.Base64.encodeToString(ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }, android.util.Base64.NO_WRAP)
                val req = "GET / HTTP/1.1\r\nHost: $host\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: $key\r\nSec-WebSocket-Version: 13\r\n\r\n"
                outputStream.write(req.toByteArray()); outputStream.flush()
                val response = inputStream.bufferedReader().readLine() ?: return "NO RESPONSE"
                return if (response.contains(" 101 ")) "ACTIVE WS $response"
                else "WS NOT UPGRADED • ${classifyHttpStatus(response)}"
            }
        }
    }

    private fun classifyHttpStatus(line: String): String {
        val code = Regex("HTTP/\\d(?:\\.\\d)?\\s+(\\d{3})").find(line)?.groupValues?.getOrNull(1)?.toIntOrNull()
        return when {
            code != null && code in 200..299 -> "HTTP RESPONSE • $line (server responds; not tunnel-active)"
            code in listOf(301, 302, 303, 307, 308) -> "HTTP REDIRECT • $line (not tunnel-active)"
            code == 421 -> "HTTP MISDIRECTED • $line (Host/SNI routing mismatch)"
            code != null && code in 400..499 -> "HTTP CLIENT ERROR • $line"
            code != null && code in 500..599 -> "HTTP SERVER ERROR • $line"
            else -> "HTTP RESPONSE • $line"
        }
    }

    private fun renderResults() {
        val rows = resultRows.toList().sortedBy { it.first }
        val text = SpannableStringBuilder()
        rows.forEach { (line, active) ->
            val start = text.length
            text.append(if (active) "🟢 " else "⚪ ")
            text.append(line)
            text.append("\n")
            text.setSpan(
                ForegroundColorSpan(if (active) 0xFF4ADE80.toInt() else 0xFFD1D5DB.toInt()),
                start, text.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
            )
        }
        output.text = text
    }

    private fun copyActiveResults() {
        val active = resultRows.filter { it.second }.map { it.first }
        if (active.isEmpty()) {
            Toast.makeText(this, "Belum ada hasil ACTIVE koneksi", Toast.LENGTH_SHORT).show()
            return
        }
        val clipboard = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("BugScanner ACTIVE", active.joinToString("\n")))
        Toast.makeText(this, "${active.size} hasil ACTIVE disalin", Toast.LENGTH_SHORT).show()
    }

    private fun saveResults() {
        val content = output.text.toString()
        if (content.isBlank()) { Toast.makeText(this, "Belum ada hasil", Toast.LENGTH_SHORT).show(); return }
        val name = "bugscanner-${System.currentTimeMillis()}.txt"
        val uri = android.content.ContentValues().apply {
            put(android.provider.MediaStore.Downloads.DISPLAY_NAME, name)
            put(android.provider.MediaStore.Downloads.MIME_TYPE, "text/plain")
        }
        val file = contentResolver.insert(android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI, uri)
        if (file != null) contentResolver.openOutputStream(file)?.use { it.write(content.toByteArray()) }
        Toast.makeText(this, "Hasil disimpan di Download/$name", Toast.LENGTH_LONG).show()
    }

    override fun onDestroy() { super.onDestroy(); executor.shutdownNow() }
}
