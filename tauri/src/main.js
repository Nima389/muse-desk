// Loading page logic. The Rust side checks for the agent, launches
// MuseDesk.exe if needed, and navigates this webview to the panel;
// this page only reports progress and offers a retry button.
const statusEl = document.getElementById("status");
const retryEl = document.getElementById("retry");

async function openPanel() {
  retryEl.hidden = true;
  statusEl.textContent = "Looking for the Muse Desk agent on 127.0.0.1:8765...";
  try {
    const invoke = window.__TAURI__.core.invoke;
    await invoke("open_panel");
    statusEl.textContent = "Opening the panel...";
  } catch (error) {
    statusEl.textContent = String(error);
    retryEl.hidden = false;
  }
}

retryEl.addEventListener("click", openPanel);

// The Rust setup hook also tries once on startup; calling here covers
// the case where that attempt finished before this page loaded.
window.addEventListener("DOMContentLoaded", () => {
  setTimeout(openPanel, 600);
});
