document.addEventListener("DOMContentLoaded", function () {
  const runBtn = document.getElementById("sandbox-run");
  const codeEl = document.getElementById("sandbox-code");
  const langEl = document.getElementById("sandbox-lang");
  const outEl = document.getElementById("sandbox-output");
  const tokenEl = document.getElementById("sandbox-token");
  const statusEl = document.getElementById("sandbox-status");

  if (!runBtn) return;

  runBtn.addEventListener("click", async function () {
    outEl.textContent = "";
    statusEl.textContent = "Çalıştırılıyor...";
    runBtn.disabled = true;
    try {
      const res = await fetch("/api/sandbox/execute", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Admin-Token": tokenEl.value,
        },
        body: JSON.stringify({
          language: langEl.value,
          code: codeEl.value
        })
      });
      if (!res.ok) {
        const j = await res.json().catch(()=>null);
        outEl.textContent = j?.detail || ("Hata: " + res.status);
      } else {
        const data = await res.json();
        outEl.textContent = "STDOUT:\n" + (data.stdout || "") + "\nSTDERR:\n" + (data.stderr || "");
      }
    } catch (e) {
      outEl.textContent = "İstek hatası: " + e.message;
    } finally {
      statusEl.textContent = "";
      runBtn.disabled = false;
    }
  });
});

