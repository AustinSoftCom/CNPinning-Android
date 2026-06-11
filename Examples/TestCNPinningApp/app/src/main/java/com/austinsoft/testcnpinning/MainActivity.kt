// Copyright (c) 2026 AustinSoft.com

package com.austinsoft.testcnpinning

import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.austinsoft.testcnpinning.databinding.ActivityMainBinding
import com.google.android.material.color.MaterialColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.Request

/**
 * The Android analog of `ContentView.swift`: shows the pinned host and a Test button that fetches
 * the URL over the pinned client, then displays the returned HTML or the error.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.valueHost.text = HOST
        binding.testButton.setOnClickListener { runTest() }
    }

    private fun runTest() {
        val app = application as TestCNPinningApplication

        binding.testButton.isEnabled = false
        showResult(getString(R.string.result_testing), isError = false)

        lifecycleScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                runCatching {
                    val request = Request.Builder().url(URL).build()
                    app.pinnedClient.newCall(request).execute().use { response ->
                        if (!response.isSuccessful) error("HTTP ${response.code}")
                        response.body?.string().orEmpty()
                    }
                }
            }
            outcome
                .onSuccess { showResult(it, isError = false) }
                .onFailure { showResult(it.message ?: it.toString(), isError = true) }

            binding.testButton.isEnabled = true
        }
    }

    private fun showResult(text: String, isError: Boolean) {
        binding.resultPlaceholder.visibility = View.GONE
        binding.resultText.visibility = View.VISIBLE
        binding.resultText.text = text
        val attr = if (isError) {
            com.google.android.material.R.attr.colorError
        } else {
            com.google.android.material.R.attr.colorOnSurface
        }
        binding.resultText.setTextColor(MaterialColors.getColor(binding.resultText, attr))
    }

    private companion object {
        const val HOST = "austinsoft.com"
        const val URL = "https://www.austinsoft.com/pinning-test.html"
    }
}
