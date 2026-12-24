/* ============================================================================
   PHOTO GUARD AI — Drag-and-Drop Uploader, AI Batch Detection & Comparison UI
   ============================================================================ */

document.addEventListener("DOMContentLoaded", () => {
  // -------------------------------------------------------------------------
  // 1. Multi-Image Drag & Drop Uploader with XHR Progress Bar
  // -------------------------------------------------------------------------
  const dropzone = document.getElementById("pg-upload-dropzone");
  const fileInput = document.getElementById("pg-upload-input");
  const previewGrid = document.getElementById("pg-upload-preview-grid");
  const uploadForm = document.getElementById("pg-upload-form");
  const progressWrap = document.getElementById("pg-upload-progress-wrap");
  const progressBar = document.getElementById("pg-upload-progress-bar");
  const progressLabel = document.getElementById("pg-upload-progress-label");
  const uploadSubmitBtn = document.getElementById("pg-upload-submit-btn");

  let selectedFiles = [];

  function validateFileClient(file) {
    const allowed = ["image/jpeg", "image/png"];
    const nameOk = /\.(jpe?g|png)$/i.test(file.name);
    if (!nameOk && !allowed.includes(file.type)) {
      return `${file.name}: Only JPG, JPEG, and PNG files are allowed.`;
    }
    if (file.size > 10 * 1024 * 1024) {
      return `${file.name}: Exceeds 10 MB limit.`;
    }
    return null;
  }

  function renderPreviews() {
    if (!previewGrid) return;
    previewGrid.innerHTML = "";
    if (!selectedFiles.length) {
      if (uploadSubmitBtn) uploadSubmitBtn.disabled = true;
      return;
    }
    if (uploadSubmitBtn) uploadSubmitBtn.disabled = false;

    selectedFiles.forEach((file, idx) => {
      const col = document.createElement("div");
      col.className = "col-6 col-md-4 col-lg-3";
      const reader = new FileReader();
      col.innerHTML = `
        <div class="pg-photo-card">
          <div class="pg-photo-thumb d-flex align-items-center justify-content-center">
            <img src="" alt="Preview" id="pg-prev-${idx}" style="opacity:0;transition:opacity 0.25s;">
          </div>
          <div class="p-2 d-flex align-items-center justify-content-between gap-2">
            <div class="text-truncate">
              <div class="small fw-semibold text-white text-truncate">${PG.escapeHtml(file.name)}</div>
              <div class="pg-muted" style="font-size:0.72rem;">${(file.size / 1024).toFixed(1)} KB</div>
            </div>
            <button type="button" class="btn btn-sm btn-pg-danger py-0 px-2" data-remove-idx="${idx}" title="Remove">
              <i class="bi bi-x"></i>
            </button>
          </div>
        </div>
      `;
      reader.onload = (ev) => {
        const img = col.querySelector(`#pg-prev-${idx}`);
        if (img) {
          img.src = ev.target.result;
          img.style.opacity = "1";
        }
      };
      reader.readAsDataURL(file);
      col.querySelector("[data-remove-idx]").addEventListener("click", () => {
        selectedFiles.splice(idx, 1);
        renderPreviews();
      });
      previewGrid.appendChild(col);
    });
  }

  function addFiles(fileList) {
    Array.from(fileList || []).forEach((file) => {
      const err = validateFileClient(file);
      if (err) {
        PG.toast(err, "danger");
        return;
      }
      if (!selectedFiles.some((f) => f.name === file.name && f.size === file.size)) {
        selectedFiles.push(file);
      }
    });
    renderPreviews();
  }

  if (dropzone && fileInput) {
    dropzone.addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", () => addFiles(fileInput.files));

    ["dragenter", "dragover"].forEach((evName) => {
      dropzone.addEventListener(evName, (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
      });
    });
    ["dragleave", "drop"].forEach((evName) => {
      dropzone.addEventListener(evName, (e) => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
      });
    });
    dropzone.addEventListener("drop", (e) => {
      if (e.dataTransfer && e.dataTransfer.files) {
        addFiles(e.dataTransfer.files);
      }
    });
  }

  if (uploadForm && fileInput && uploadForm.getAttribute("data-ajax-upload") === "true") {
    uploadForm.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!selectedFiles.length) {
        PG.toast("Please select at least one image first.", "warning");
        return;
      }
      const formData = new FormData();
      formData.append("csrf_token", PG.csrfToken);
      formData.append("source_label", (uploadForm.querySelector("[name='source_label']") || {}).value || "Manual Upload");
      formData.append("notes", (uploadForm.querySelector("[name='notes']") || {}).value || "");
      selectedFiles.forEach((f) => formData.append("images", f));

      if (progressWrap) progressWrap.classList.remove("d-none");
      if (uploadSubmitBtn) uploadSubmitBtn.disabled = true;

      const xhr = new XMLHttpRequest();
      xhr.open("POST", uploadForm.getAttribute("action") || "/upload", true);
      xhr.setRequestHeader("X-Requested-With", "XMLHttpRequest");
      xhr.setRequestHeader("X-CSRFToken", PG.csrfToken);

      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable && progressBar && progressLabel) {
          const pct = Math.round((ev.loaded / ev.total) * 100);
          progressBar.style.width = pct + "%";
          progressLabel.textContent = pct < 100 ? `Uploading & fingerprinting... ${pct}%` : "Validating images with Pillow & ImageHash...";
        }
      };

      xhr.onload = () => {
        try {
          const res = JSON.parse(xhr.responseText);
          if (xhr.status >= 200 && xhr.status < 300 && res.ok) {
            PG.toast(res.message || "Images uploaded successfully!", "success");
            if (res.errors && res.errors.length) {
              res.errors.forEach((msg) => PG.toast(msg, "warning"));
            }
            setTimeout(() => window.location.reload(), 850);
          } else {
            PG.toast(res.error || "Upload failed.", "danger");
            (res.errors || []).forEach((msg) => PG.toast(msg, "danger"));
            if (uploadSubmitBtn) uploadSubmitBtn.disabled = false;
          }
        } catch {
          PG.toast("Unexpected server response during upload.", "danger");
          if (uploadSubmitBtn) uploadSubmitBtn.disabled = false;
        }
      };
      xhr.onerror = () => {
        PG.toast("Network error occurred while uploading.", "danger");
        if (uploadSubmitBtn) uploadSubmitBtn.disabled = false;
      };
      xhr.send(formData);
    });
  }

  // -------------------------------------------------------------------------
  // 2. AI Image Detection Runner
  // -------------------------------------------------------------------------
  const runScanBtn = document.getElementById("pg-run-detection-btn");
  const scanOverlay = document.getElementById("pg-scan-overlay");
  const liveResultsArea = document.getElementById("pg-live-results");
  const selectAllRefs = document.getElementById("pg-select-all-refs");
  const selectAllUploads = document.getElementById("pg-select-all-uploads");

  function syncCardHighlight(checkbox) {
    const card = checkbox.closest(".pg-photo-card");
    if (card) card.classList.toggle("selected", checkbox.checked);
  }
  document.querySelectorAll(".pg-ref-check, .pg-upload-check").forEach((cb) => {
    syncCardHighlight(cb);
    cb.addEventListener("change", () => syncCardHighlight(cb));
  });

  if (selectAllRefs) {
    selectAllRefs.addEventListener("change", () => {
      document.querySelectorAll(".pg-ref-check").forEach((cb) => {
        cb.checked = selectAllRefs.checked;
        syncCardHighlight(cb);
      });
    });
  }
  if (selectAllUploads) {
    selectAllUploads.addEventListener("change", () => {
      document.querySelectorAll(".pg-upload-check").forEach((cb) => {
        cb.checked = selectAllUploads.checked;
        syncCardHighlight(cb);
      });
    });
  }

  if (runScanBtn) {
    runScanBtn.addEventListener("click", async () => {
      const refIds = Array.from(document.querySelectorAll(".pg-ref-check:checked")).map((el) => el.value);
      const upIds = Array.from(document.querySelectorAll(".pg-upload-check:checked")).map((el) => el.value);

      if (!upIds.length) {
        PG.toast("Select at least one uploaded image to compare.", "warning");
        return;
      }

      if (scanOverlay) scanOverlay.classList.add("active");
      runScanBtn.disabled = true;

      try {
        const resp = await PG.fetch("/api/detection/run", {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({ reference_ids: refIds, upload_ids: upIds }),
        });
        const data = await resp.json();
        if (!resp.ok || !data.ok) {
          PG.toast(data.error || "Detection failed.", "danger");
          return;
        }

        PG.toast(
          `Completed ${data.comparisons} AI comparison(s). ${data.alerts_created} new alert(s) triggered.`,
          data.alerts_created > 0 ? "warning" : "success",
          6000
        );
        if (PG.refreshNotifications) PG.refreshNotifications();
        renderLiveResults(data.results || []);
      } catch {
        PG.toast("Network error running AI image matching engine.", "danger");
      } finally {
        if (scanOverlay) scanOverlay.classList.remove("active");
        runScanBtn.disabled = false;
      }
    });
  }

  function renderLiveResults(results) {
    if (!liveResultsArea) return;
    if (!results.length) {
      liveResultsArea.innerHTML = `<div class="pg-empty-state"><p class="pg-muted mb-0">No comparison pairs processed.</p></div>`;
      return;
    }

    const cards = results
      .map((r) => {
        const cls = r.classification === "High Similarity" ? "high" : r.classification === "Possible Match" ? "possible" : "low";
        const badgeCls = r.classification === "High Similarity" ? "badge-high" : r.classification === "Possible Match" ? "badge-possible" : "badge-low";
        return `
          <div class="pg-glass p-3 p-md-4 mb-3">
            <div class="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
              <div>
                <span class="pg-mono small text-info me-2">${PG.escapeHtml(r.scan_uid)}</span>
                <span class="pg-badge ${badgeCls}">${PG.escapeHtml(r.classification)}</span>
                ${r.alert_created ? `<span class="pg-badge status-new ms-1"><i class="bi bi-bell-fill"></i> Alert Created</span>` : ""}
              </div>
              <div class="d-flex align-items-center gap-2">
                <span class="fs-4 fw-bold pg-display text-white">${Number(r.similarity_score).toFixed(1)}%</span>
                <a href="${PG.escapeHtml(r.detail_url)}" class="btn btn-sm btn-pg-outline">
                  <i class="bi bi-zoom-in"></i> Full Forensic View
                </a>
              </div>
            </div>

            <div class="row g-3 align-items-center">
              <div class="col-md-5">
                <div class="row g-2">
                  <div class="col-6 text-center">
                    <div class="rounded-3 overflow-hidden border border-info border-opacity-25 bg-black" style="aspect-ratio:4/3;">
                      <img src="${PG.escapeHtml(r.ref_url)}" class="w-100 h-100 object-fit-cover" alt="Reference">
                    </div>
                    <div class="small pg-muted mt-1 text-truncate">Ref: ${PG.escapeHtml(r.reference_title)}</div>
                  </div>
                  <div class="col-6 text-center">
                    <div class="rounded-3 overflow-hidden border border-secondary border-opacity-50 bg-black" style="aspect-ratio:4/3;">
                      <img src="${PG.escapeHtml(r.upload_url)}" class="w-100 h-100 object-fit-cover" alt="Uploaded">
                    </div>
                    <div class="small pg-muted mt-1 text-truncate">Test: ${PG.escapeHtml(r.uploaded_filename)}</div>
                  </div>
                </div>
              </div>
              <div class="col-md-7">
                <div class="mb-2">
                  <div class="d-flex justify-content-between small mb-1"><span>Composite Similarity Estimate</span><strong class="text-white">${Number(r.similarity_score).toFixed(1)}%</strong></div>
                  <div class="pg-progress"><div class="pg-progress-bar ${cls}" style="width:${Math.min(100, r.similarity_score)}%"></div></div>
                </div>
                <div class="row g-2 mt-2 small">
                  <div class="col-6 col-sm-3"><div class="p-2 rounded-3 bg-black bg-opacity-25 border border-secondary border-opacity-25"><div class="pg-muted">pHash</div><div class="fw-bold text-white">${r.phash_score.toFixed(1)}%</div><div class="pg-muted" style="font-size:0.7rem;">dist ${r.phash_distance}/64</div></div></div>
                  <div class="col-6 col-sm-3"><div class="p-2 rounded-3 bg-black bg-opacity-25 border border-secondary border-opacity-25"><div class="pg-muted">dHash</div><div class="fw-bold text-white">${r.dhash_score.toFixed(1)}%</div><div class="pg-muted" style="font-size:0.7rem;">dist ${r.dhash_distance}/64</div></div></div>
                  <div class="col-6 col-sm-3"><div class="p-2 rounded-3 bg-black bg-opacity-25 border border-secondary border-opacity-25"><div class="pg-muted">ORB</div><div class="fw-bold text-white">${r.orb_score.toFixed(1)}%</div><div class="pg-muted" style="font-size:0.7rem;">${r.orb_good_matches} match / ${r.orb_inliers} inl.</div></div></div>
                  <div class="col-6 col-sm-3"><div class="p-2 rounded-3 bg-black bg-opacity-25 border border-secondary border-opacity-25"><div class="pg-muted">Histogram</div><div class="fw-bold text-white">${r.histogram_score.toFixed(1)}%</div><div class="pg-muted" style="font-size:0.7rem;">HSV corr.</div></div></div>
                </div>
              </div>
            </div>
            <p class="small pg-muted mt-3 mb-0"><i class="bi bi-info-circle text-warning me-1"></i>${PG.escapeHtml(r.observation)}</p>
          </div>
        `;
      })
      .join("");

    liveResultsArea.innerHTML = `
      <div class="d-flex align-items-center justify-content-between mb-3">
        <h5 class="mb-0"><i class="bi bi-cpu text-info me-2"></i>Latest Scan Output (${results.length} Pair${results.length > 1 ? "s" : ""})</h5>
        <a href="/history" class="small">View full detection history <i class="bi bi-arrow-right"></i></a>
      </div>
      ${cards}
    `;
    liveResultsArea.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // -------------------------------------------------------------------------
  // 3. Interactive Side-by-Side Comparison Slider (Results Page)
  // -------------------------------------------------------------------------
  const sliderBox = document.getElementById("pg-compare-slider");
  if (sliderBox) {
    const topWrap = sliderBox.querySelector(".pg-compare-top-wrap");
    const range = sliderBox.querySelector(".pg-compare-range");
    const syncSliderWidth = () => {
      sliderBox.style.setProperty("--slider-full-w", sliderBox.clientWidth + "px");
    };
    syncSliderWidth();
    window.addEventListener("resize", syncSliderWidth);
    if (range && topWrap) {
      range.addEventListener("input", () => {
        topWrap.style.width = range.value + "%";
      });
    }
  }
});
