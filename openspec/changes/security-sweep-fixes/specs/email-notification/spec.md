## ADDED Requirements

### Requirement: Message bodies travel as 7-bit text
The SMTP sender SHALL send the UTF-8 body with the quoted-printable transfer encoding, so the transfer carries only 7-bit octets and no line longer than 998 octets, whatever extensions the server offers (RFC 6152 §3, RFC 5321 §2.4 and §4.5.3.1.6). The received body SHALL decode to the text given, with CRLF line endings.

#### Scenario: Non-ASCII body to a server without 8BITMIME
- **WHEN** a message whose body contains `Masuk — tautan` is delivered to a test SMTP server that does not offer 8BITMIME
- **THEN** every octet of the transfer is below 128, and the decoded body contains `Masuk — tautan`

#### Scenario: Long line
- **WHEN** a message whose body holds a 1200-octet link on one line is delivered
- **THEN** no line of the transfer exceeds 998 octets, and the decoded body holds the link unbroken
