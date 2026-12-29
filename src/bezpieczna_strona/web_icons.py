"""Ikony karty przeglądarki (favicon) panelu."""

from __future__ import annotations

import base64
import struct

FAVICON_SVG: bytes = (
    b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect x="2" y="2" width="60" height="60" rx="14" fill="#0d0f0e"/>'
    b'<path d="M32 11l18 7v13.500c0 11.500-7.500 18.500-18 22-10.500-3.500-18-10.500-18-22V18z" fill="#2ea043"/>'
    b'<path d="M23.500 32.500l6 6 11.500-12.500" fill="none" stroke="#fff" stroke-width="4.500" stroke-linecap="round" stroke-linejoin="round"/>'
    b'</svg>'
)

_FAVICON_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAD70lEQVR4nOybz2sTQRTH30Rpc7BNBcVfeBBEBQ/1kII/zmrFq6AnPXhpD9KDd/8D"
    "D8VDvXgRBMU/wPrjqgjNwRyEVoWe/IEN2iSCJmjWeZNMOtnMJLs78zbJbj8QsslOfny/82b27e6bDKScDKScnWEa53K58w3Pm+W2nQYPjvG39sBw"
    "UAIGH6ABbzOMLZfL5ZdBP8iCNNqVy80z8Bb45nEYDdY8YIu/yuWlfg17GsB7PN9g3iLv7bMwijB4k/HYAo+IgrmJAd7rV3mvP4YEwKPhGo+GJ7p9"
    "O3RvJkk8wnv5ylg2u1qv1d5r9nUiwh68FUggGWAz/uHQdRgUYz6h6LR1DIHmbA9zkFwO86HwnQ+FdhR0REDrUJdo/Brbc4BIcsB7ATGRPToBuy8d"
    "Ett/PlXh57PPEBd8Lrggk6V2JigyvEBpUXSkaHz2vz81exA2l7+I19RmCK0AwoC25ImpydcUCY8UqxPeCzSDzAieIFU3K+eamy0mcpMb4DC3N/V2"
    "WIiiolQtV/bihmqAB5ao49pWuA6XUcENENqdGOCqt4PiIiqsDYhbtAk04/fHijiShMHagCOLMzBMrC+Ey96lAam/IrRtAKScbQMg5Qy1AfOnrkPx"
    "xivxwG0KhtYAFDw3vSVa3XZJqPsCceEXT8nQGWASf7/4ECgYKgN6iV96l3ADTOIL34pk4hEyA/L7p2GGP5B+ArCtSfzN57eBEhIDdL1pMgHFP7h4"
    "V7uPWjwSyxCQZvhNGLR4JHIe0Ov8e4WHrh80wZ/MzBsOdSi+oPmOKP+lHySJEP553WFLNQF7Pt+aI1TCireFbAjIcPfPBfg6v29aKx5NiyJ+IBEQ"
    "5HocmqCLBJN4ysOdCfJJ0BQJKrbibS6OWk2CQUPPFAnIoHpeElsmqIsEF+LlJfKoWBmAoXfg1onA7VWxeKh0Mdvb3iixMkAOgzD3BlyGu23vI9Z5"
    "QJy3tSl+29oAjAAXPREWV7/pJBPEnrBJRsLi8iaps1T4673VWExwXU3i9FyA2gT8bvwNlzg/GaIygUI84rRAQgVvnWPdjwsoymXk3WE1DyiBwxIZ"
    "+YdtTSCKqJLcIC+SQqJEA1XIC5QiqXal6PjY+Em+4wwQIHMFxljfrBHbbjxap80tPHhar9VETeRACiX9ESFDPK58Qi2U7CiN5BMhxlxsq0LQiCj1"
    "PZas8QmwfQbXUSw9ls3+445chphA4X9/1CFOPGB31GLpruJYyslw4CiTn6QrEcI1NpBQdNq6DMAVFbjGBhIGatItntKuGcK1NbjGBtfaQALotWjK"
    "eC6AH8A1NjhuYFTBZXNcg0l8s0kAUrtw0k9ql84mmdTXCf4HAAD//zO0EQcAAAAGSURBVAMAXecEW7t9N0wAAAAASUVORK5CYII="
)

FAVICON_PNG: bytes = base64.b64decode(_FAVICON_PNG_B64)
# Plik ICO z osadzonym PNG 64x64.
FAVICON_ICO: bytes = struct.pack("<HHHBBBBHHII", 0, 1, 1, 64, 64, 0, 0, 1, 32, len(FAVICON_PNG), 22) + FAVICON_PNG
