# Phase 15 – Early Warning & Predictive Intelligence 2.0

## Goal
Evolve the existing global and entity-level early-warning pipeline without introducing parallel alert delivery or presenting index extrapolation as incident prediction.

## Sprint A – Signal and baseline review
Retain the existing evidence-led early-warning score and rolling six-day collection baseline. Expose measured source coverage, signal-family diversity and historical maturity alongside the predictive output.

## Sprint B – Robust temporal ensemble
Add a robust Theil–Sen slope + OLS consensus + EWMA level model. Detect acceleration, volatility and model disagreement. Preserve the existing predictor for backwards compatibility.

## Sprint C – Bounded outlook and uncertainty
Provide configurable 6h–168h index outlook, a lower/upper heuristic dispersion band, model-quality grade and transparent confidence basis. This band is not a calibrated statistical confidence interval.

## Sprint D – Entity and vulnerability trajectories
Project global and per-entity early-warning histories. Add a 14-day vulnerability activity series distinguishing high-EPSS records, CISA KEV membership and public Exploit-DB references.

## Sprint E – Risk and evidence convergence
Expose persistent signal drivers across recent assessment snapshots and current entity-level signals. Keep strategic risk movements and campaign indicators as separate evidence families.

## Sprint F – Dashboard integration
Connect the existing Predictive Threat Intelligence panel to the predictive endpoint (the prior UI declared prediction state but did not fetch it). Add horizon selection, forecast band, quality grade, driver persistence and vulnerability trajectory.

## Sprint G – Tests and documentation
Add deterministic unit tests for the robust predictor and document model semantics. No schema migration is required.

## API
- Existing: GET /api/fusion/predictive (legacy-compatible linear trend)
- New: GET /api/fusion/predictive-v2?horizon_hours=24&entity_limit=50

## Interpretation
The model extrapolates only the stored early-warning index. It does not predict a real-world attack or successful exploitation. EPSS, KEV and Exploit-DB are kept as distinct vulnerability evidence signals; public exploit references are not treated as confirmation of exploitation.
