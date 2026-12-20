import logging
import resend

from app.config import OTP_VALID_MINUTES, RESEND_API_KEY, RESEND_FROM

logger = logging.getLogger(__name__)


def _build_otp_html(to_email: str, otp: str, valid_minutes: int) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>RUDRAVEKSH Verification Code</title>
</head>
<body style="margin:0;padding:0;background-color:#090b10;font-family:Segoe UI,Roboto,Arial,sans-serif;color:#e6edf3;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background-color:#090b10;padding:32px 16px;">
    <tr>
      <td align="center">
        <table width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background-color:#111622;border:1px solid #1f293d;border-radius:12px;overflow:hidden;">
          <tr>
            <td style="padding:24px 28px;background:linear-gradient(135deg,#171e2e 0%,#0f1420 100%);border-bottom:1px solid #1f293d;">
              <div style="font-size:12px;letter-spacing:2px;color:#00d9ff;font-weight:700;text-transform:uppercase;">
                RUDRAVEKSH Security
              </div>
              <h1 style="margin:6px 0 0;font-size:20px;font-weight:600;color:#ffffff;">
                Verify Your Account
              </h1>
            </td>
          </tr>
          <tr>
            <td style="padding:28px;">
              <p style="margin:0 0 14px;font-size:14px;line-height:1.6;color:#c9d1d9;">
                Hello <strong style="color:#ffffff;">{to_email}</strong>,
              </p>
              <p style="margin:0 0 22px;font-size:14px;line-height:1.6;color:#c9d1d9;">
                Use the one-time verification code below to complete your sign-up or login on <strong>RUDRAVEKSH</strong>:
              </p>
              <div style="text-align:center;margin:20px 0 24px;">
                <span style="display:inline-block;padding:14px 28px;font-size:28px;font-weight:700;letter-spacing:8px;color:#00d9ff;background-color:#090d16;border:1px solid #00d9ff55;border-radius:8px;">
                  {otp}
                </span>
              </div>
              <p style="margin:0 0 10px;font-size:13px;line-height:1.5;color:#9da7b3;">
                This code will expire in <strong style="color:#ffffff;">{valid_minutes} minutes</strong>.
              </p>
              <p style="margin:0;font-size:12px;line-height:1.5;color:#7d8590;">
                If you did not request this verification code, you can safely ignore this email.
              </p>
            </td>
          </tr>
          <tr>
            <td style="padding:16px 28px;background-color:#0c1019;border-top:1px solid #1f293d;font-size:12px;color:#7d8590;">
              RUDRAVEKSH Malware &amp; APK Intelligence
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""


def send_otp_email(to_email: str, otp: str) -> None:
    """Sends OTP via Resend API; falls back to console log if not configured or on error."""
    if not RESEND_API_KEY:
        logger.warning("RESEND_API_KEY not configured. Dev OTP for %s: %s", to_email, otp)
        print(f"[DEV OTP] {to_email} -> {otp} (expires in {OTP_VALID_MINUTES}m)")
        return

    resend.api_key = RESEND_API_KEY

    try:
        response = resend.Emails.send({
            "from": RESEND_FROM,
            "to": [to_email],
            "subject": "Your RUDRAVEKSH Verification Code",
            "html": _build_otp_html(to_email=to_email, otp=otp, valid_minutes=OTP_VALID_MINUTES),
            "text": (
                f"Your RUDRAVEKSH verification code is: {otp}\n"
                f"It expires in {OTP_VALID_MINUTES} minutes."
            ),
        })
        logger.info("OTP email sent via Resend to %s (id: %s)", to_email, response.get("id"))
    except Exception as exc:
        logger.error("Failed to send OTP via Resend to %s: %s", to_email, exc)
        print(f"[RESEND FALLBACK OTP] {to_email} -> {otp} (error: {exc})")