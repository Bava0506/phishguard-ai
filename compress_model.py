"""Run once on YOUR computer (inside your venv) to shrink model.joblib before uploading."""
import joblib, os
m = joblib.load("model.joblib")
before = os.path.getsize("model.joblib") / 1e6
joblib.dump(m, "model.joblib", compress=3)
print("model.joblib: %.1f MB -> %.1f MB" % (before, os.path.getsize("model.joblib") / 1e6))
