package com.example.speaker

import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.SharedPreferences // 引入存储库
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import java.security.MessageDigest // 用于计算 SHA-256
class MainActivity : AppCompatActivity() {

    private lateinit var etInput: EditText
    private lateinit var tvStatus: TextView
    private lateinit var prefs: SharedPreferences // 定义存储对象

    // 默认关键词
    private val DEFAULT_KEY = "中科大"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        // 1. 初始化存储
        prefs = getSharedPreferences("SecretConfig", Context.MODE_PRIVATE)
        initDefaultKey() // 确保有默认值

        etInput = findViewById(R.id.etInput)
        tvStatus = findViewById(R.id.tvStatus)

        // 2. 加密按钮：获取存储的 Key 传给 C
        findViewById<Button>(R.id.btnEncrypt).setOnClickListener {
            val text = etInput.text.toString()
            if (text.isNotEmpty()) {
                val currentKey = getCurrentKeyHash() // 获取当前密钥
                val encryptedHex = encryptNative(text, currentKey) // 传给 C
                copyToClipboard(encryptedHex)
                tvStatus.text = "加密成功，已复制"
                Toast.makeText(this, "加密完成", Toast.LENGTH_SHORT).show()
            }
        }

        // 3. 解密按钮：获取存储的 Key 传给 C
        findViewById<Button>(R.id.btnTestDecrypt).setOnClickListener {
            checkClipboardAndDecrypt()
        }

        // 4. 设置按钮逻辑
        findViewById<Button>(R.id.btnSettings).setOnClickListener {
            showSettingsDialog()
        }

        checkOverlayPermission()
    }

    // --- 初始化默认密钥 ---
    private fun initDefaultKey() {
        if (!prefs.contains("user_key_hash")) {
            // 如果是第一次安装，没有任何记录，则存入“中科大”的哈希
            val defaultHash = sha256(DEFAULT_KEY)
            prefs.edit().putString("user_key_hash", defaultHash).apply()
        }
    }

    // --- 获取当前密钥（直接返回 Hash）---
    private fun getCurrentKeyHash(): String {
        return prefs.getString("user_key_hash", sha256(DEFAULT_KEY)) ?: sha256(DEFAULT_KEY)
    }

    // --- 新增：设置弹窗 ---
    private fun showSettingsDialog() {
        val inputEdit = EditText(this)
        inputEdit.hint = "输入新的口令..."

        AlertDialog.Builder(this)
            .setTitle("身份口令设置")
            .setMessage("设置通信口令。只有口令相同的双方才能互解消息。\n口令一旦设置即不可见，也不可找回旧的口令。\n\n当前状态：${if(isDefaultKey()) "默认公共口令 (中科大)" else "已设置私有口令"}")
            .setView(inputEdit)
            .setPositiveButton("设置并覆盖") { _, _ ->
                val newKey = inputEdit.text.toString().trim()
                if (newKey.isNotEmpty()) {
                    // 核心逻辑：只存 Hash，不存原文
                    val newHash = sha256(newKey)
                    prefs.edit().putString("user_key_hash", newHash).apply()
                    Toast.makeText(this, "口令已更新！请确保对方也设置了相同的词。", Toast.LENGTH_LONG).show()
                }
            }
            .setNeutralButton("恢复默认") { _, _ ->
                val defaultHash = sha256(DEFAULT_KEY)
                prefs.edit().putString("user_key_hash", defaultHash).apply()
                Toast.makeText(this, "已恢复到公共口令 (中科大)", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("取消", null)
            .show()
    }

    // 判断是否在使用默认Key (用于UI显示)
    private fun isDefaultKey(): Boolean {
        val current = getCurrentKeyHash()
        return current == sha256(DEFAULT_KEY)
    }

    // --- 辅助工具：SHA-256 哈希计算 ---
    private fun sha256(input: String): String {
        val bytes = MessageDigest.getInstance("SHA-256").digest(input.toByteArray())
        return bytes.joinToString("") { "%02x".format(it) }
    }

    // 修改解密逻辑，传入 Key
    private fun checkClipboardAndDecrypt() {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        if (!clipboard.hasPrimaryClip()) {
            Toast.makeText(this, "剪贴板为空", Toast.LENGTH_SHORT).show()
            return
        }
        val item = clipboard.primaryClip?.getItemAt(0)
        val pasteText = item?.text?.toString()

        if (pasteText.isNullOrEmpty()) return

        val hexRegex = Regex("^[0-9A-Fa-f]+$")
        if (pasteText.length % 2 != 0 || !hexRegex.matches(pasteText)) {
            Toast.makeText(this, "剪贴板内容无效", Toast.LENGTH_SHORT).show()
            return
        }

        try {
            val currentKey = getCurrentKeyHash() // 获取密钥
            // 传给 C
            val result = decryptNative(pasteText, currentKey)

            when (result) {
                "ERROR_EXPIRED" -> {
                    // 这里稍微修改一下文案，因为现在也可能是因为密钥不对
                    showErrorDialog("解密失败", "无法还原信息。\n可能原因：\n1. 口令不匹配（请检查右上角设置）\n2. 信息已过期（超过30秒）")
                }
                "ERROR_INVALID_FORMAT" -> Toast.makeText(this, "数据格式错误", Toast.LENGTH_SHORT).show()
                "Error" -> Toast.makeText(this, "内部错误", Toast.LENGTH_SHORT).show()
                else -> showResultDialog(result)
            }
        } catch (e: Exception) {
            e.printStackTrace()
        }
    }
    // --- 1. 复制到剪贴板 ---
    private fun copyToClipboard(text: String) {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("Encrypted", text)
        clipboard.setPrimaryClip(clip)
    }

    // --- 2. 显示解密结果的精美弹窗 ---
    // 依赖之前创建的 dialog_decrypted.xml 布局
    private fun showResultDialog(text: String) {
        // 加载自定义布局
        val dialogView = android.view.LayoutInflater.from(this).inflate(R.layout.dialog_decrypted, null)

        // 创建弹窗
        val dialog = AlertDialog.Builder(this)
            .setView(dialogView)
            .setCancelable(true)
            .create()

        // 设置背景透明，否则圆角 CardView 四周会有白色直角
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)

        // 绑定布局里的控件 (确保 dialog_decrypted.xml 里的 ID 对应)
        val tvContent = dialogView.findViewById<TextView>(R.id.tvDecryptedContent)
        val btnCopy = dialogView.findViewById<Button>(R.id.btnDialogCopy)
        val btnClose = dialogView.findViewById<Button>(R.id.btnDialogClose)

        // 设置内容
        tvContent.text = text

        // 复制按钮事件
        btnCopy.setOnClickListener {
            copyToClipboard(text)
            Toast.makeText(this, "明文已复制", Toast.LENGTH_SHORT).show()
            dialog.dismiss()
        }

        // 关闭按钮事件
        btnClose.setOnClickListener {
            dialog.dismiss()
        }

        dialog.show()
    }

    // --- 3. 检查悬浮窗权限 ---
    private fun checkOverlayPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            if (!Settings.canDrawOverlays(this)) {
                // 只是建议开启，不强求，否则用户体验不好
                Toast.makeText(this, "建议授予权限以获得更好的弹窗体验", Toast.LENGTH_LONG).show()
                try {
                    val intent = android.content.Intent(
                        Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                        android.net.Uri.parse("package:$packageName")
                    )
                    startActivity(intent)
                } catch (e: Exception) {
                    e.printStackTrace()
                }
            }
        }
    }
    // 增加一个通用的错误弹窗方法
    private fun showErrorDialog(title: String, msg: String) {
        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(msg)
            .setIcon(android.R.drawable.ic_dialog_alert)
            .setPositiveButton("知道了", null)
            .show()
    }
    // ... (其他 UI 辅助函数保持不变，如 showResultDialog, copyToClipboard) ...

    // --- JNI 接口定义更新 (增加 keyword 参数) ---
    external fun encryptNative(text: String, keyword: String): String
    external fun decryptNative(text: String, keyword: String): String

    companion object {
        init {
            System.loadLibrary("speaker") // 你的库名
        }
    }
}