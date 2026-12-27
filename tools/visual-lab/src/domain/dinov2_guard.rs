//! Pure Sans-I/O preprocessing and residual visual anomaly scoring for `dinov2-small` INT8.
//!
//! Operates on residual images (after blanking OCR text, faces, stamps, and barcodes) so that
//! unmasked photos, portraits, handwritten scribbles, or unexpected graphic regions produce
//! a measurable cosine distance from a blank-paper baseline.

use super::image_buf::RgbImageBuf;
use crate::{Failure, Result};

/// Pinned SHA-256 of `.broxy/gate2-round2/models/vision/model_int8.onnx` (`facebook/dinov2-small` INT8, Apache-2.0).
pub const SHA_DINOV2_SMALL_INT8: &str =
    "dfce54a839b491f395c516350ebb4a78f947e9170a6beac0f2bc5638e0f09d61";

/// Expected embedding width of `dinov2-small` (`last_hidden_state: [1, 257, 384]`).
pub const DINOV2_DIM: usize = 384;

/// L2-normalized CLS + mean-patch feature pair extracted from `dinov2-small`.
#[derive(Clone, Debug, PartialEq)]
pub struct Dinov2Embedding {
    pub cls: Vec<f32>,
    pub mean_patch: Vec<f32>,
}

/// Visual anomaly verdict comparing a residual canvas against a clean-blank reference.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Dinov2AnomalyScore {
    pub cls_distance: f32,
    pub patch_distance: f32,
    pub max_distance: f32,
    pub anomalous: bool,
}

/// Prepares ImageNet-normalized NCHW RGB `[1, 3, 224, 224]` input for `dinov2-small`.
pub fn dinov2_preprocess_rgb(img: &RgbImageBuf) -> Result<Vec<f32>> {
    img.imagenet_rgb(224)
}

/// Decodes `[1, 257, 384]` `last_hidden_state` into L2-normalized CLS and mean-patch vectors.
pub fn dinov2_decode_hidden(shape: &[i64], values: &[f32]) -> Result<Dinov2Embedding> {
    if shape != [1, 257, 384] {
        return Err(Failure::Ocr);
    }
    let (rows, rem) = values.as_chunks::<DINOV2_DIM>();
    if !rem.is_empty() {
        return Err(Failure::Ocr);
    }
    let (first, patches) = rows.split_first().ok_or(Failure::Ocr)?;
    if patches.is_empty() {
        return Err(Failure::Ocr);
    }
    let cls = l2_normalize(first.to_vec())?;
    let mut mean_patch = vec![0.0_f32; DINOV2_DIM];
    for row in patches {
        for (acc, &v) in mean_patch.iter_mut().zip(row) {
            *acc += v;
        }
    }
    let mean_patch = l2_normalize(mean_patch)?;
    Ok(Dinov2Embedding { cls, mean_patch })
}

/// Computes cosine distance `(1 - cos_sim)` from a clean-paper baseline embedding.
/// Any non-finite score fails closed (`anomalous = true`).
pub fn score_residual_anomaly(
    baseline: &Dinov2Embedding,
    observed: &Dinov2Embedding,
    threshold: f32,
) -> Result<Dinov2AnomalyScore> {
    let cls_sim = cosine_dot(&baseline.cls, &observed.cls)?;
    let patch_sim = cosine_dot(&baseline.mean_patch, &observed.mean_patch)?;
    let cls_distance = (1.0 - cls_sim).clamp(0.0, 2.0);
    let patch_distance = (1.0 - patch_sim).clamp(0.0, 2.0);
    let max_distance = cls_distance.max(patch_distance);
    Ok(Dinov2AnomalyScore {
        cls_distance,
        patch_distance,
        max_distance,
        anomalous: !max_distance.is_finite() || max_distance >= threshold,
    })
}

fn cosine_dot(a: &[f32], b: &[f32]) -> Result<f32> {
    if a.len() != b.len() || a.is_empty() {
        return Err(Failure::Ocr);
    }
    let dot: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    if !dot.is_finite() {
        return Err(Failure::Ocr);
    }
    Ok(dot.clamp(-1.0, 1.0))
}

fn l2_normalize(mut vec: Vec<f32>) -> Result<Vec<f32>> {
    let norm = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    if !norm.is_finite() || norm <= 0.0 {
        return Err(Failure::Ocr);
    }
    for v in &mut vec {
        *v /= norm;
    }
    Ok(vec)
}
