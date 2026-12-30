<?php
/**
 * Spectranox — contact form handler.
 *
 * Receives a JSON POST from the React contact form, validates it, optionally
 * stores it in MySQL, and emails it to you. Returns JSON.
 *
 * Local testing:  php -S localhost:8000 -t backend
 * Production:     deploy this folder to public_html/api/ on Hostinger.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';

// ----- Headers / CORS -----
/* Was "Access-Control-Allow-Origin: *", which let any website post enquiries
   through a visitor's browser. Same allow-list as every other endpoint now. */
guard_cors(['POST']);

/** Send a JSON response and stop. */
function respond(int $code, bool $success, string $message): void
{
    http_response_code($code);
    echo json_encode(['success' => $success, 'message' => $message]);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    respond(405, false, 'Method not allowed.');
}

// ----- Parse input (accept JSON body or form-encoded) -----
$data = guard_body();

$clean = static fn ($v) => trim(strip_tags(is_scalar($v) ? (string) $v : ''));

$name     = guard_header_text($clean($data['name'] ?? ''), 200); // one line: it is also used in mail headers
$email    = $clean($data['email'] ?? '');
$phone    = mb_substr($clean($data['phone'] ?? ''), 0, 60);
$interest = mb_substr($clean($data['interest'] ?? ''), 0, 160);
$message  = $clean($data['message'] ?? '');

// ----- Validate -----
$errors = [];
if ($name === '' || mb_strlen($name) > 120) {
    $errors[] = 'a valid name';
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 190) {
    $errors[] = 'a valid email address';
}
if ($message === '' || mb_strlen($message) > 5000) {
    $errors[] = 'a message';
}
if ($errors) {
    respond(422, false, 'Please provide ' . implode(', ', $errors) . '.');
}

$ip       = guard_client_ip();
$storedDb = false;
$sentMail = false;
$pdo      = null;

// ----- Store in MySQL -----
try {
    $pdo = require __DIR__ . '/connection.php';
} catch (Throwable $e) {
    $pdo = null;
}
if ($pdo instanceof PDO) {
    // Before the insert, and independent of whether it succeeds.
    guard_rate_limit($pdo, 'contact', 8, 300);
    try {
        $stmt = $pdo->prepare(
            'INSERT INTO leads (name, email, phone, interest, message, ip)
             VALUES (:name, :email, :phone, :interest, :message, :ip)'
        );
        $stmt->execute([
            ':name' => $name, ':email' => $email, ':phone' => $phone,
            ':interest' => $interest, ':message' => $message, ':ip' => $ip,
        ]);
        $storedDb = true;
        $leadId = (int) $pdo->lastInsertId();
        guard_log($pdo, null, 'lead.create', [
            'category' => 'lead',
            'target'   => ['lead', $leadId],
            'summary'  => 'Contact form enquiry from ' . $name . ($interest !== '' ? ' about ' . $interest : ''),
            'meta'     => ['email' => $email],
        ]);
    } catch (Throwable $e) {
        // Don't expose DB errors to the client; fall back to email.
        error_log('Spectranox contact DB error: ' . $e->getMessage());
    }
}

// ----- Email notification -----
/* Overridable per deployment. The literals stay as the fallback because they
   are the addresses this business actually uses — deriving them from the
   request host instead would silently redirect enquiries the day the site is
   served from a domain that has no mailbox. contact@spectranox.in is the
   owner's address (2026-12-01); spectranox.com has no mail service. */
$to      = getenv('SPECTRANOX_CONTACT_TO')   ?: 'contact@spectranox.in';
$from    = getenv('SPECTRANOX_CONTACT_FROM') ?: 'no-reply@spectranox.in';
if ($to !== '') {
    /* Nothing the visitor typed may carry a line break into a header: a name
       of "x\r\nBcc: a@b.c" used to add recipients to this mail (strip_tags
       keeps CR/LF). The email is already validated and cannot contain one. */
    $hName   = str_replace(['"', '<', '>'], '', guard_header_text($name, 120));
    $subject = 'New enquiry from ' . $hName;
    $body = "You received a new contact form submission:\n\n"
        . "Name:     {$name}\n"
        . "Email:    {$email}\n"
        . "Phone:    {$phone}\n"
        . "Interest: {$interest}\n"
        . "IP:       {$ip}\n\n"
        . "Message:\n{$message}\n";
    $headers = "From: {$from}\r\n"
        . "Reply-To: \"{$hName}\" <{$email}>\r\n"
        . "Content-Type: text/plain; charset=utf-8\r\n";

    // mail() requires a configured MTA. It works on Hostinger; on localhost it
    // may silently fail — that's fine, the DB path still captures.
    $sentMail = @mail($to, $subject, $body, $headers);
}

// ----- Result -----
if ($storedDb || $sentMail) {
    respond(200, true, 'Thanks! Your message has been received.');
}

respond(
    500,
    false,
    'We could not deliver your message right now. Please email us directly.'
);
