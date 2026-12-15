//! Quick start: parse a multipart MIME email, inspect headers and attachments, edit content,
//! and re-serialize.

use laravel_rust_mail_mime::{HeaderConsts, MailMimeError, MailMimeParser};

fn main() -> Result<(), MailMimeError> {
    let raw = "From: Alice Example <alice@example.com>\r\n\
               To: Bob Example <bob@example.test>\r\n\
               Subject: =?UTF-8?Q?Caf=C3=A9_report?=\r\n\
               MIME-Version: 1.0\r\n\
               Content-Type: multipart/mixed; boundary=\"mix-1\"\r\n\r\n\
               --mix-1\r\n\
               Content-Type: text/plain; charset=UTF-8\r\n\r\n\
               Hello Bob, see the attached CSV.\r\n\
               --mix-1\r\n\
               Content-Type: text/csv; name=\"report.csv\"\r\n\
               Content-Disposition: attachment; filename=\"report.csv\"\r\n\
               Content-Transfer-Encoding: base64\r\n\r\n\
               aWQsbmFtZQoxLGFscGhhCg==\r\n\
               --mix-1--\r\n";

    let mut message = MailMimeParser::new().parse_str(raw)?;
    println!("Subject: {}", message.subject().unwrap_or_default());
    if let Some(from) = message.header(HeaderConsts::FROM, 0) {
        println!("From: {}", from.decoded_value());
    }
    println!("Text: {}", message.text_content(0)?.unwrap_or_default().trim());
    println!("Attachments: {}", message.attachment_count());

    message.set_html_part("<p>Hello Bob, see the attached CSV.</p>", "UTF-8")?;
    let serialized = message.to_mime_string()?;
    println!("Re-serialized bytes: {}", serialized.len());
    Ok(())
}
