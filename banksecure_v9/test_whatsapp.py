# save as test_whatsapp.py and run: python test_whatsapp.py
import os
from dotenv import load_dotenv
load_dotenv("official_api/.env")

from twilio.rest import Client

sid   = os.environ["TWILIO_ACCOUNT_SID"]
token = os.environ["TWILIO_AUTH_TOKEN"]
FROM  = os.environ["TWILIO_WHATSAPP_FROM"]
TO    = "+918340787449"   # ← put YOUR phone number here (the one that sent "join whole-weak")

client = Client(sid, token)
msg = client.messages.create(
    from_=FROM,
    to=f"whatsapp:{TO}",
    body="🏦 *NexaBank Test* — WhatsApp is working! OTP would appear here."
)
print(f"Status : {msg.status}")
print(f"SID    : {msg.sid}")