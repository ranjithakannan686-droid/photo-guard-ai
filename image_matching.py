import hashlib
import io
import json
import uuid
from pathlib import Path
from typing import Optional

import cv2
import imagehash
import numpy as np
from PIL import Image, ImageOps, UnidentifiedImageError

from config import Config

# Guard against decompression bombs
Image.MAX_IMAGE_PIXELS = Config.MAX_IMAGE_PIXELS

ALLOWED_FORMATS = {"JPEG": ("jpg", "image/jpeg"), "PNG": ("png", "image/png")}


class ImageValidationError(ValueError):
    """Raised when an uploaded image fails security or format validation."""


def allowed_extension(filename: str) -> bool:
    if not filename or "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in Config.ALLOWED_EXTENSIONS


def _open_normalized_pil(source) -> Image.Image:
    try:
        img = Image.open(source)
        img.load()
        img = ImageOps.exif_transpose(img)
        if img.mode not in ("RGB", "RGBA", "L"):
            img = img.convert("RGB")
        elif img.mode == "RGBA":
            bg = Image.new("RGB", img.size, (11, 18, 38))
            bg.paste(img, mask=img.split()[-1])
            img = bg
        elif img.mode == "L":
            img = img.convert("RGB")
        return img
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise ImageValidationError(f"Invalid or unsupported image file: {exc}") from exc


def validate_and_inspect_bytes(raw_bytes: bytes, original_filename: str) -> dict:
    if not allowed_extension(original_filename):
        raise ImageValidationError("Only JPG, JPEG, and PNG image files are permitted.")
    if not raw_bytes:
        raise ImageValidationError("The uploaded file is empty.")
    if len(raw_bytes) > Config.MAX_FILE_SIZE:
        max_mb = Config.MAX_FILE_SIZE // (1024 * 1024)
        raise ImageValidationError(f"File exceeds the {max_mb} MB size limit.")

    try:
        with Image.open(io.BytesIO(raw_bytes)) as probe:
            fmt = (probe.format or "").upper()
            probe.verify()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise ImageValidationError("File content is not a valid JPG or PNG image.") from exc

    if fmt not in ALLOWED_FORMATS:
        raise ImageValidationError("File content must be a genuine JPEG or PNG image.")

    normalized_ext, mime_type = ALLOWED_FORMATS[fmt]
    pil_img = _open_normalized_pil(io.BytesIO(raw_bytes))
    width, height = pil_img.size
    if width < 16 or height < 16:
        raise ImageValidationError("Image dimensions are too small (minimum 16×16 pixels).")

    phash_val = str(imagehash.phash(pil_img, hash_size=8))
    dhash_val = str(imagehash.dhash(pil_img, hash_size=8))
    kp_count = count_orb_keypoints_pil(pil_img)
    sha256 = hashlib.sha256(raw_bytes).hexdigest()

    return {
        "normalized_ext": normalized_ext,
        "stored_filename": f"{uuid.uuid4().hex}.{normalized_ext}",
        "mime_type": mime_type,
        "file_size": len(raw_bytes),
        "width": width,
        "height": height,
        "sha256_hash": sha256,
        "phash": phash_val,
        "dhash": dhash_val,
        "orb_keypoint_count": kp_count,
    }


def save_validated_image(raw_bytes: bytes, dest_dir: Path, stored_filename: str) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    target = (dest_dir / stored_filename).resolve()
    target.relative_to(dest_dir.resolve())
    target.write_bytes(raw_bytes)
    return target


def _pil_to_cv_bgr(pil_img: Image.Image, max_dim: int = 800) -> np.ndarray:
    arr = np.array(pil_img, dtype=np.uint8)
    bgr = cv2.cvtColor(arr, cv2.COLOR_RGB2BGR)
    h, w = bgr.shape[:2]
    largest = max(h, w)
    if largest > max_dim:
        scale = max_dim / float(largest)
        bgr = cv2.resize(bgr, (max(1, int(w * scale)), max(1, int(h * scale))), interpolation=cv2.INTER_AREA)
    return bgr


def _preprocess_gray_clahe(bgr: np.ndarray) -> np.ndarray:
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
    return clahe.apply(gray)


def count_orb_keypoints_pil(pil_img: Image.Image) -> int:
    bgr = _pil_to_cv_bgr(pil_img, max_dim=800)
    gray = _preprocess_gray_clahe(bgr)
    orb = cv2.ORB_create(nfeatures=1000, scaleFactor=1.2, nlevels=8)
    kp = orb.detect(gray, None)
    return len(kp) if kp is not None else 0


def _hash_distance_to_score(distance: int, bits: int = 64) -> float:
    # Random unrelated 64-bit hashes average distance ~32.
    # Distance 0 => 100%, 4 => 87.5%, 8 => 75%, 16 => 50%, >=32 => 0%.
    half = bits / 2.0
    score = (1.0 - (float(distance) / half)) * 100.0
    return round(max(0.0, min(100.0, score)), 2)


def _compute_hsv_hist_score(bgr1: np.ndarray, bgr2: np.ndarray) -> float:
    hsv1 = cv2.cvtColor(bgr1, cv2.COLOR_BGR2HSV)
    hsv2 = cv2.cvtColor(bgr2, cv2.COLOR_BGR2HSV)
    hist1 = cv2.calcHist([hsv1], [0, 1, 2], None, [16, 16, 8], [0, 180, 0, 256, 0, 256])
    hist2 = cv2.calcHist([hsv2], [0, 1, 2], None, [16, 16, 8], [0, 180, 0, 256, 0, 256])
    cv2.normalize(hist1, hist1, 0, 1, cv2.NORM_MINMAX)
    cv2.normalize(hist2, hist2, 0, 1, cv2.NORM_MINMAX)
    corr = float(cv2.compareHist(hist1, hist2, cv2.HISTCMP_CORREL))
    if np.isnan(corr):
        return 0.0
    return round(max(0.0, min(100.0, corr * 100.0)), 2)


def _classify_similarity(score: float) -> str:
    if score >= Config.HIGH_SIMILARITY_THRESHOLD:
        return "High Similarity"
    if score >= Config.POSSIBLE_MATCH_THRESHOLD:
        return "Possible Match"
    return "No Strong Match"


def _build_observation(classification: str, score: float, phash_d: int, dhash_d: int, inliers: int, good: int) -> str:
    disclaimer = (
        "Note: Similarity percentages are algorithmic estimates generated by perceptual hashing and "
        "local feature matching — they do not constitute proof of ownership or unauthorized usage. "
        "Please perform manual verification before taking action."
    )
    if classification == "High Similarity":
        summary = (
            f"Strong visual correspondence detected ({score:.1f}% composite score; "
            f"pHash distance {phash_d}/64, dHash distance {dhash_d}/64, {good} ORB matches / {inliers} geometric inliers)."
        )
    elif classification == "Possible Match":
        summary = (
            f"Moderate visual similarity observed ({score:.1f}% composite score; "
            f"pHash distance {phash_d}/64, dHash distance {dhash_d}/64, {good} ORB matches / {inliers} geometric inliers). "
            "Cropping, compression, filters, or partial reuse may explain partial alignment."
        )
    else:
        summary = (
            f"No strong visual match identified ({score:.1f}% composite score; "
            f"pHash distance {phash_d}/64, dHash distance {dhash_d}/64, {good} ORB matches)."
        )
    return f"{summary} {disclaimer}"


def _render_match_visualization(
    bgr_ref: np.ndarray,
    kp_ref,
    bgr_test: np.ndarray,
    kp_test,
    matches_to_draw: list,
    output_path: Path,
    score: float,
    classification: str,
) -> bool:
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        h_target = 340

        def _resize_h(img):
            h, w = img.shape[:2]
            scale = h_target / float(max(1, h))
            new_w = max(80, min(560, int(w * scale)))
            return cv2.resize(img, (new_w, h_target), interpolation=cv2.INTER_AREA), new_w / float(w), scale

        ref_disp, rx, ry = _resize_h(bgr_ref)
        test_disp, tx, ty = _resize_h(bgr_test)

        # Build styled dark-navy canvas
        gap = 36
        pad = 22
        header_h = 46
        canvas_w = pad + ref_disp.shape[1] + gap + test_disp.shape[1] + pad
        canvas_h = header_h + h_target + pad

        canvas = np.zeros((canvas_h, canvas_w, 3), dtype=np.uint8)
        canvas[:, :] = (28, 14, 8)  # Deep navy BGR

        # Subtle header bar
        canvas[:header_h, :] = (46, 22, 12)
        cv2.line(canvas, (0, header_h - 1), (canvas_w, header_h - 1), (212, 170, 30), 1)

        # Paste images
        x_ref = pad
        y_img = header_h + 6
        x_test = pad + ref_disp.shape[1] + gap
        if y_img + h_target > canvas_h:
            y_img = header_h

        canvas[y_img : y_img + h_target, x_ref : x_ref + ref_disp.shape[1]] = ref_disp
        canvas[y_img : y_img + h_target, x_test : x_test + test_disp.shape[1]] = test_disp

        # Image borders
        cv2.rectangle(canvas, (x_ref - 1, y_img - 1), (x_ref + ref_disp.shape[1], y_img + h_target), (235, 160, 48), 1)
        cv2.rectangle(canvas, (x_test - 1, y_img - 1), (x_test + test_disp.shape[1], y_img + h_target), (237, 88, 148), 1)

        # Draw top ORB connecting lines
        top_matches = sorted(matches_to_draw, key=lambda m: m.distance)[:35]
        for idx, m in enumerate(top_matches):
            p1 = kp_ref[m.queryIdx].pt
            p2 = kp_test[m.trainIdx].pt
            pt1 = (int(x_ref + p1[0] * rx), int(y_img + p1[1] * ry))
            pt2 = (int(x_test + p2[0] * tx), int(y_img + p2[1] * ty))
            color = (255, 212, 0) if idx % 2 == 0 else (247, 110, 168)  # Electric cyan & violet BGR
            cv2.circle(canvas, pt1, 3, color, -1, cv2.LINE_AA)
            cv2.circle(canvas, pt2, 3, color, -1, cv2.LINE_AA)
            cv2.line(canvas, pt1, pt2, color, 1, cv2.LINE_AA)

        # Labels
        badge_color = (129, 185, 16) if score >= 75 else ((11, 158, 245) if score >= 45 else (148, 163, 184))
        cv2.putText(
            canvas,
            f"REFERENCE PHOTO",
            (x_ref, 28),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.52,
            (255, 212, 0),
            1,
            cv2.LINE_AA,
        )
        score_text = f"SIMILARITY: {score:.1f}%  [{classification.upper()}]  ({len(top_matches)} plotted keypoints)"
        cv2.putText(
            canvas,
            score_text,
            (max(x_ref + 190, canvas_w // 2 - 220), 28),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.48,
            badge_color,
            1,
            cv2.LINE_AA,
        )
        cv2.putText(
            canvas,
            "COMPARED IMAGE",
            (x_test + max(0, test_disp.shape[1] - 145), 28),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.52,
            (247, 110, 168),
            1,
            cv2.LINE_AA,
        )

        cv2.imwrite(str(output_path), canvas)
        return True
    except Exception:
        return False


def _best_center_crop_pil(pil_img: Image.Image, ratio: float = 0.85) -> Image.Image:
    w, h = pil_img.size
    nw, nh = max(16, int(w * ratio)), max(16, int(h * ratio))
    left = (w - nw) // 2
    top = (h - nh) // 2
    return pil_img.crop((left, top, left + nw, top + nh))


def compare_images(
    ref_path: Path,
    test_path: Path,
    save_viz_path: Optional[Path] = None,
) -> dict:
    """
    Runs multi-algorithm AI-assisted image similarity comparison:
      1. Perceptual Hashing (pHash)
      2. Difference Hashing (dHash)
      3. ORB Keypoint Extraction + Lowe's Ratio Test + RANSAC Homography Inliers
      4. HSV 3D Color Histogram Correlation
    Returns rich metrics dictionary with composite score in [0, 100].
    """
    ref_pil = _open_normalized_pil(ref_path)
    test_pil = _open_normalized_pil(test_path)

    # 1 & 2. Perceptual & Difference Hashing
    ref_ph = imagehash.phash(ref_pil, hash_size=8)
    test_ph = imagehash.phash(test_pil, hash_size=8)
    ref_dh = imagehash.dhash(ref_pil, hash_size=8)
    test_dh = imagehash.dhash(test_pil, hash_size=8)

    phash_dist = int(ref_ph - test_ph)
    dhash_dist = int(ref_dh - test_dh)
    phash_score = _hash_distance_to_score(phash_dist, 64)
    dhash_score = _hash_distance_to_score(dhash_dist, 64)

    # Preprocess for OpenCV
    ref_bgr = _pil_to_cv_bgr(ref_pil, max_dim=800)
    test_bgr = _pil_to_cv_bgr(test_pil, max_dim=800)
    ref_gray = _preprocess_gray_clahe(ref_bgr)
    test_gray = _preprocess_gray_clahe(test_bgr)

    # 3. ORB Feature Matching
    orb = cv2.ORB_create(nfeatures=1000, scaleFactor=1.2, nlevels=8)
    kp_ref, des_ref = orb.detectAndCompute(ref_gray, None)
    kp_test, des_test = orb.detectAndCompute(test_gray, None)

    n_kp_ref = len(kp_ref) if kp_ref is not None else 0
    n_kp_test = len(kp_test) if kp_test is not None else 0

    good_matches = []
    inlier_matches = []
    inlier_count = 0

    if des_ref is not None and des_test is not None and len(des_ref) >= 2 and len(des_test) >= 2:
        matcher = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=False)
        raw_pairs = matcher.knnMatch(des_ref, des_test, k=2)
        for pair in raw_pairs:
            if len(pair) == 2:
                m, n = pair
                if m.distance < 0.75 * n.distance:
                    good_matches.append(m)

        # Geometric verification with RANSAC when sufficient matches exist
        if len(good_matches) >= 10:
            src_pts = np.float32([kp_ref[m.queryIdx].pt for m in good_matches]).reshape(-1, 1, 2)
            dst_pts = np.float32([kp_test[m.trainIdx].pt for m in good_matches]).reshape(-1, 1, 2)
            _, mask = cv2.findHomography(src_pts, dst_pts, cv2.RANSAC, 5.0)
            if mask is not None:
                mask_flat = mask.ravel().tolist()
                inlier_matches = [m for m, keep in zip(good_matches, mask_flat) if keep]
                inlier_count = len(inlier_matches)

    good_count = len(good_matches)
    min_kp = max(1, min(n_kp_ref, n_kp_test))
    inlier_ratio = (inlier_count / float(good_count)) if good_count else 0.0

    # Calibrated ORB score (rewards geometric consistency and resists random texture noise)
    effective_matches = inlier_count if inlier_count >= 6 else good_count * 0.45
    count_component = min(1.0, effective_matches / 38.0) * 100.0
    ratio_component = min(1.0, (good_count / float(min_kp)) * 2.8) * 100.0
    orb_score = round(max(0.0, min(100.0, 0.70 * count_component + 0.30 * ratio_component)), 2)

    # 4. Color Histogram Correlation
    hist_score = _compute_hsv_hist_score(ref_bgr, test_bgr)

    # 5. Crop-resilient check ONLY if geometric ORB matches show real structural overlap
    crop_assisted = False
    if inlier_count >= 12 and inlier_ratio >= 0.45:
        crop_candidates = [
            (ref_pil, _best_center_crop_pil(test_pil, 0.85)),
            (_best_center_crop_pil(ref_pil, 0.85), test_pil),
        ]
        for cr, ct in crop_candidates:
            cp_d = int(imagehash.phash(cr, 8) - imagehash.phash(ct, 8))
            cd_d = int(imagehash.dhash(cr, 8) - imagehash.dhash(ct, 8))
            cp_s = _hash_distance_to_score(cp_d, 64)
            cd_s = _hash_distance_to_score(cd_d, 64)
            if cp_s > phash_score:
                phash_score = cp_s
                phash_dist = cp_d
                crop_assisted = True
            if cd_s > dhash_score:
                dhash_score = cd_s
                dhash_dist = cd_d
                crop_assisted = True

    # 6. Weighted Composite Score
    if n_kp_ref < 12 or n_kp_test < 12:
        composite = 0.50 * phash_score + 0.35 * dhash_score + 0.15 * hist_score
        weighting_mode = "hash_primary_low_texture"
    else:
        base_composite = 0.35 * phash_score + 0.25 * dhash_score + 0.32 * orb_score + 0.08 * hist_score
        # Boost crop/rotation copies verified by strong RANSAC homography inliers
        if inlier_count >= 22 and inlier_ratio >= 0.48:
            geom_composite = 0.22 * phash_score + 0.13 * dhash_score + 0.58 * orb_score + 0.07 * hist_score
            composite = max(base_composite, geom_composite)
            weighting_mode = "geometric_orb_boosted"
        else:
            composite = base_composite
            weighting_mode = "balanced_multimodal"

    similarity_score = round(max(0.0, min(100.0, composite)), 2)
    classification = _classify_similarity(similarity_score)
    observation = _build_observation(classification, similarity_score, phash_dist, dhash_dist, inlier_count, good_count)

    viz_saved = False
    if save_viz_path is not None:
        draw_set = inlier_matches if len(inlier_matches) >= 6 else good_matches
        viz_saved = _render_match_visualization(
            ref_bgr,
            kp_ref or [],
            test_bgr,
            kp_test or [],
            draw_set,
            save_viz_path,
            similarity_score,
            classification,
        )

    details = {
        "weighting_mode": weighting_mode,
        "crop_assisted_hash": crop_assisted,
        "inlier_ratio": round(inlier_ratio, 3),
        "ref_phash": str(ref_ph),
        "test_phash": str(test_ph),
        "ref_dhash": str(ref_dh),
        "test_dhash": str(test_dh),
        "ref_dimensions": f"{ref_pil.size[0]}×{ref_pil.size[1]}",
        "test_dimensions": f"{test_pil.size[0]}×{test_pil.size[1]}",
        "algorithm_weights": {
            "phash": 35 if weighting_mode == "balanced_multimodal" else (50 if weighting_mode == "hash_primary_low_texture" else 22),
            "dhash": 25 if weighting_mode == "balanced_multimodal" else (35 if weighting_mode == "hash_primary_low_texture" else 13),
            "orb": 32 if weighting_mode == "balanced_multimodal" else (0 if weighting_mode == "hash_primary_low_texture" else 58),
            "histogram": 8 if weighting_mode == "balanced_multimodal" else (15 if weighting_mode == "hash_primary_low_texture" else 7),
        },
    }

    return {
        "phash_distance": phash_dist,
        "phash_score": phash_score,
        "dhash_distance": dhash_dist,
        "dhash_score": dhash_score,
        "orb_good_matches": good_count,
        "orb_inliers": inlier_count,
        "orb_total_kp_ref": n_kp_ref,
        "orb_total_kp_test": n_kp_test,
        "orb_score": orb_score,
        "histogram_score": hist_score,
        "similarity_score": similarity_score,
        "classification": classification,
        "observation": observation,
        "viz_saved": viz_saved,
        "algorithm_details_json": json.dumps(details),
        "algorithm_details": details,
    }
