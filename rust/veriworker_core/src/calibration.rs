//! Exact O(N) Pool-Adjacent-Violators (PAVA) Isotonic Calibration, Damped Newton-Raphson Platt
//! Scaling, and ECE/MCE/Brier Metrics in GIL-free Rust.
//!
//! Guarantees 100% numerical parity with `veriworker/calibration_gate.py`.

#[inline]
fn sigmoid(z: f64) -> f64 {
    if z >= 0.0 {
        let ez = (-z).exp();
        1.0 / (1.0 + ez)
    } else {
        let ez = z.exp();
        ez / (1.0 + ez)
    }
}

#[inline]
fn logit(p: f64) -> f64 {
    let p_clip = p.clamp(1e-12, 1.0 - 1e-12);
    (p_clip / (1.0 - p_clip)).ln()
}

#[inline]
fn round_n(v: f64, decimals: i32) -> f64 {
    let factor = 10_f64.powi(decimals);
    (v * factor).round() / factor
}

/// Returns `(ece, mce, brier, Vec<(bin_low, mean_conf, emp_acc, count)>)`.
pub fn compute_calibration_metrics_native(
    probs: &[f64],
    labels: &[bool],
    n_bins: usize,
) -> Result<(f64, f64, f64, Vec<(f64, f64, f64, usize)>), &'static str> {
    let n = probs.len();
    if n == 0 || labels.len() != n || n_bins == 0 {
        return Err("probs and labels must be non-empty and equal length");
    }

    let nf = n as f64;
    let mut brier_sum = 0.0_f64;
    for (&p, &y) in probs.iter().zip(labels.iter()) {
        let d = p - if y { 1.0 } else { 0.0 };
        brier_sum += d * d;
    }
    let brier = brier_sum / nf;

    let mut ece = 0.0_f64;
    let mut mce = 0.0_f64;
    let mut bins_out = Vec::with_capacity(n_bins);

    for b in 0..n_bins {
        let low = (b as f64) / (n_bins as f64);
        let high = ((b + 1) as f64) / (n_bins as f64);
        let is_last = b + 1 == n_bins;

        let mut count = 0usize;
        let mut conf_sum = 0.0_f64;
        let mut acc_sum = 0.0_f64;

        for (&p, &y) in probs.iter().zip(labels.iter()) {
            let in_bin = (p >= low && p < high) || (is_last && p >= low && p <= high);
            if in_bin {
                count += 1;
                conf_sum += p;
                if y {
                    acc_sum += 1.0;
                }
            }
        }
        if count == 0 {
            continue;
        }
        let cf = count as f64;
        let mean_conf = conf_sum / cf;
        let emp_acc = acc_sum / cf;
        let gap = (mean_conf - emp_acc).abs();
        ece += (cf / nf) * gap;
        if gap > mce {
            mce = gap;
        }
        bins_out.push((
            round_n(low, 2),
            round_n(mean_conf, 4),
            round_n(emp_acc, 4),
            count,
        ));
    }

    Ok((round_n(ece, 5), round_n(mce, 5), round_n(brier, 5), bins_out))
}

/// Exact O(N log N) sort + O(N) stack-based Pool-Adjacent-Violators (PAVA) isotonic regression.
/// Returns `(thresholds, values)`.
pub fn fit_isotonic_pava_native(
    raw_scores: &[f64],
    labels: &[bool],
) -> Result<(Vec<f64>, Vec<f64>), &'static str> {
    let n = raw_scores.len();
    if n == 0 || labels.len() != n {
        return Err("raw_scores and labels must match and be non-empty");
    }

    let mut paired: Vec<(f64, f64)> = raw_scores
        .iter()
        .zip(labels.iter())
        .map(|(&x, &y)| (x, if y { 1.0 } else { 0.0 }))
        .collect();
    // Stable ascending sort matching Python Timsort
    paired.sort_by(|a, b| a.0.total_cmp(&b.0));

    // Each block: (x_min, x_max, sum_y, count)
    let mut blocks: Vec<[f64; 4]> = Vec::with_capacity(n);
    for (x, y) in paired {
        blocks.push([x, x, y, 1.0]);
        while blocks.len() >= 2 {
            let len = blocks.len();
            let mean_prev = blocks[len - 2][2] / blocks[len - 2][3];
            let mean_curr = blocks[len - 1][2] / blocks[len - 1][3];
            if mean_prev > mean_curr {
                let curr = blocks.pop().unwrap();
                let top = blocks.last_mut().unwrap();
                top[1] = curr[1];
                top[2] += curr[2];
                top[3] += curr[3];
            } else {
                break;
            }
        }
    }

    let thresholds = blocks.iter().map(|blk| blk[1]).collect();
    let values = blocks
        .iter()
        .map(|blk| (blk[2] / blk[3]).clamp(0.005, 0.995))
        .collect();
    Ok((thresholds, values))
}

/// Damped Newton-Raphson Platt Scaling solver with Bayesian target smoothing.
/// Returns `(a, b)`.
pub fn fit_platt_newton_native(
    raw_scores: &[f64],
    labels: &[bool],
    max_iter: usize,
) -> Result<(f64, f64), &'static str> {
    let n = raw_scores.len();
    if n == 0 || labels.len() != n {
        return Err("raw_scores and labels must match and be non-empty");
    }

    let xs: Vec<f64> = raw_scores.iter().map(|&s| logit(s)).collect();
    let n_pos = labels.iter().filter(|&&y| y).count() as f64;
    let n_neg = (n as f64) - n_pos;
    let t_pos = (n_pos + 1.0) / (n_pos + 2.0);
    let t_neg = 1.0 / (n_neg + 2.0);
    let ts: Vec<f64> = labels.iter().map(|&y| if y { t_pos } else { t_neg }).collect();

    let mut a = 0.0_f64;
    let mut b = 0.0_f64;
    let reg = 1e-4_f64;

    let loss_fn = |ca: f64, cb: f64| -> f64 {
        let mut total = 0.5 * reg * (ca * ca + cb * cb);
        for (&x, &t) in xs.iter().zip(ts.iter()) {
            let z = ca * x + cb;
            total += z.max(0.0) - z * t + (-z.abs()).exp().ln_1p();
        }
        total
    };

    let mut cur_loss = loss_fn(a, b);
    for _ in 0..max_iter {
        let mut g_a = reg * a;
        let mut g_b = reg * b;
        let mut h_aa = reg;
        let mut h_ab = 0.0_f64;
        let mut h_bb = reg;

        for (&x, &t) in xs.iter().zip(ts.iter()) {
            let p = sigmoid(a * x + b);
            let diff = p - t;
            let w = p * (1.0 - p);
            g_a += diff * x;
            g_b += diff;
            h_aa += w * x * x;
            h_ab += w * x;
            h_bb += w;
        }

        let det = h_aa * h_bb - h_ab * h_ab;
        if det <= 1e-15 {
            break;
        }
        let da = (h_bb * g_a - h_ab * g_b) / det;
        let db = (-h_ab * g_a + h_aa * g_b) / det;

        let mut step = 1.0_f64;
        while step >= 1e-4 {
            let na = a - step * da;
            let nb = b - step * db;
            let n_loss = loss_fn(na, nb);
            if n_loss <= cur_loss + 1e-12 {
                a = na;
                b = nb;
                cur_loss = n_loss;
                break;
            }
            step *= 0.5;
        }
        if step * (da.abs() + db.abs()) < 1e-7 {
            break;
        }
    }

    Ok((a, b))
}
