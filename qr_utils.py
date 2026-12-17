"""QR code URL extraction (Module 3). Uses OpenCV's built-in QR detector."""
import cv2
import numpy as np

ALLOWED_EXT = {"png", "jpg", "jpeg", "webp", "bmp"}
MAX_SIDE = 3000


def decode_qr(image_bytes: bytes) -> list:
    """Return a list of decoded QR strings (may be empty). Raises ValueError for non-images."""
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        raise ValueError("That file is not a readable image.")
    h, w = img.shape[:2]
    if max(h, w) > MAX_SIDE:
        scale = MAX_SIDE / max(h, w)
        img = cv2.resize(img, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA)

    detector = cv2.QRCodeDetector()
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    attempts = [img, gray]
    # small QR codes / low contrast: try upscaling and thresholding
    attempts.append(cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC))
    attempts.append(cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1])
    # add a white border: helps when the QR touches the image edge
    attempts.append(cv2.copyMakeBorder(gray, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255))

    for candidate in attempts:
        try:
            ok, decoded, _pts, _ = detector.detectAndDecodeMulti(candidate)
            if ok:
                found = [d for d in decoded if d]
                if found:
                    return found
            single, _, _ = detector.detectAndDecode(candidate)
            if single:
                return [single]
        except cv2.error:
            continue
    return []
