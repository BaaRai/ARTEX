<?php
/**
 * Spectranox — job application intake.
 *
 * Accepts a multipart POST from the /careers/:slug page: the applicant's
 * contact details, the two screening answers, and a resume file.
 *
 * The upload is the part worth being careful about. This directory is served
 * by Apache, so anything writable here that Apache will execute is a remote
 * code execution hole. Three things close it: the extension is whitelisted
 * against a fixed list, the stored filename is generated rather than taken
 * from the client, and an .htaccess denying execution is dropped alongside.
 */

declare(strict_types=1);

require_once __DIR__ . '/_guard.php';
guard_cors(['POST']);

function respond(int $code, bool $ok, string $message, array $extra = []): void
{
    http_response_code($code);
    echo json_encode(array_merge(['success' => $ok, 'message' => $message], $extra));
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    respond(405, false, 'Method not allowed.');
}

$clean = static fn ($v) => trim(strip_tags((string) ($v ?? '')));

$jobId    = (int) ($_POST['job_id'] ?? 0);
$name     = guard_header_text($clean($_POST['name'] ?? ''), 200);
$email    = $clean($_POST['email'] ?? '');
$phone    = mb_substr($clean($_POST['phone'] ?? ''), 0, 40);
$whyHire  = $clean($_POST['why_hire'] ?? '');
$whyUs    = $clean($_POST['why_us'] ?? '');

$errors = [];
if ($jobId <= 0)                                    { $errors[] = 'the role you are applying for'; }
if ($name === '' || mb_strlen($name) > 160)         { $errors[] = 'your name'; }
if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 190) { $errors[] = 'a valid email address'; }
if (mb_strlen($whyHire) < 40)                       { $errors[] = 'a little more on why we should hire you'; }
if (mb_strlen($whyUs) < 40)                         { $errors[] = 'a little more on why you want to work with us'; }
if (mb_strlen($whyHire) > 4000 || mb_strlen($whyUs) > 4000) {
    $errors[] = 'answers under 4000 characters';
}
if ($errors) {
    respond(422, false, 'Please provide ' . implode(', ', $errors) . '.');
}

try {
    $pdo = require __DIR__ . '/connection.php';
    guard_rate_limit($pdo, 'apply-job', 6, 600);

    $check = $pdo->prepare("SELECT id, title, is_open FROM internships WHERE id = :id LIMIT 1");
    $check->execute([':id' => $jobId]);
    $job = $check->fetch(PDO::FETCH_ASSOC);

    if (!$job) {
        respond(404, false, 'That role could not be found.');
    }
    if ((int) $job['is_open'] !== 1) {
        respond(409, false, 'This role has closed. Take a look at the other openings.');
    }

    /* A repeat submission for the same role and address is stored as a NEW
       application (2026-12-11 security review). It used to overwrite the
       earlier answers and CV, and since nobody signs in to apply, anyone who
       knew an applicant's email could replace their application. The team
       sees both and the older one is never touched. */
    $dupe = $pdo->prepare("SELECT id FROM job_application WHERE job_id = :job AND email = :email ORDER BY id DESC LIMIT 1");
    $dupe->execute([':job' => $jobId, ':email' => $email]);
    $existingId = (int) ($dupe->fetchColumn() ?: 0);

    // ---------- resume ----------
    $resumePath = null;
    $resumeName = null;

    $file = $_FILES['resume'] ?? null;
    if (!$file || ($file['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) {
        respond(422, false, 'Please attach your resume.');
    }
    if (($file['error'] ?? 1) !== UPLOAD_ERR_OK) {
        respond(422, false, 'That file did not upload cleanly. Please try again.');
    }
    if (($file['size'] ?? 0) > 5 * 1024 * 1024) {
        respond(422, false, 'Please keep the resume under 5MB.');
    }

    $ALLOWED = ['pdf' => 'application/pdf', 'doc' => 'application/msword',
                'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'];

    $original = (string) ($file['name'] ?? 'resume');
    $ext = strtolower((string) pathinfo($original, PATHINFO_EXTENSION));
    if (!isset($ALLOWED[$ext])) {
        respond(422, false, 'Resumes must be a PDF, DOC or DOCX.');
    }
    // The bytes must be a real PDF/Word file, not a renamed page or script.
    if (guard_upload_check($file, array_keys($ALLOWED), 5 * 1024 * 1024) !== null) {
        respond(422, false, 'That file does not look like a real PDF, DOC or DOCX. Please export it again and retry.');
    }

    /* CVs are personal data: private folder, random name, read by staff
       through file.php (2026-12-11). */
    $privateRel = guard_private_dir($pdo);
    $dir = __DIR__ . '/' . $privateRel . '/';
    if (!is_dir($dir)) {
        respond(500, false, 'Could not store the resume. Please email it to us instead.');
    }

    /* Belt and braces: even with the extension whitelist, make sure nothing
       under this directory can ever be run as a script. */
    $guard = $dir . '.htaccess';
    if (!file_exists($guard)) {
        @file_put_contents(
            $guard,
            "php_flag engine off\nRemoveHandler .php .phtml .php3 .php4 .php5 .php7 .phps\n"
            . "AddType text/plain .php .phtml .php3 .php4 .php5 .php7 .phps\nOptions -ExecCGI\n"
        );
    }

    // Generated name, so a hostile filename never reaches the filesystem.
    $stored = (string) guard_private_name('resume.' . $ext, array_keys($ALLOWED));
    if (!move_uploaded_file($file['tmp_name'], $dir . $stored)) {
        respond(500, false, 'Could not store the resume. Please email it to us instead.');
    }

    $resumePath = $privateRel . '/' . $stored;
    $resumeName = mb_substr(preg_replace('/[^\w\s\.\-]/u', '', $original) ?: 'resume', 0, 200);

    // ---------- save ----------
    $stmt = $pdo->prepare(
        "INSERT INTO job_application (job_id, name, email, phone, why_hire, why_us, resume_path, resume_name)
         VALUES (:job, :name, :email, :phone, :why_hire, :why_us, :rpath, :rname)"
    );
    $stmt->execute([
        ':job' => $jobId, ':name' => $name, ':email' => $email, ':phone' => $phone,
        ':why_hire' => $whyHire, ':why_us' => $whyUs, ':rpath' => $resumePath, ':rname' => $resumeName,
    ]);

    $newId = (int) $pdo->lastInsertId();
    guard_log($pdo, null, $existingId > 0 ? 'job_application.resubmit' : 'job_application.create', [
        'category' => 'lead', 'target' => ['job_application', $newId],
        'summary'  => ($existingId > 0 ? 'Another application (earlier #' . $existingId . ' kept) for ' : 'New application for ')
            . $job['title'] . ' from ' . $name,
        'meta'     => ['job_id' => $jobId, 'email' => $email, 'earlier_application' => $existingId ?: null],
    ]);
    respond(201, true, $existingId > 0
        ? 'Thanks. We have added this as a new application for ' . $job['title'] . '; your earlier one is kept too.'
        : 'Thanks. Your application for ' . $job['title'] . ' is in.');
} catch (Throwable $e) {
    error_log('[spectranox] apply-job failed: ' . $e->getMessage());
    respond(500, false, 'Something went wrong on our side. Please try again.');
}
