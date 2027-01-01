<!-- VIBETAGS-START -->
# Rules for PaillierCrt

## PII / Privacy Guardrails
- **Rule**: Never log or expose runtime values of this element.
- **Reason**: Holds the primes p and q, which break the key outright: never log them, never add a toString, and never turn this into a record, whose generated toString would print them
<!-- VIBETAGS-END -->
