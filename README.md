# Daystar Academy School Management System

## Demo login
- Username: `admin`
- Password: `admin`

The credentials above are intentionally simple for a local demonstration only. This is a front-end prototype; anyone who can inspect its JavaScript can bypass this login. Do not deploy it with real student records or treat this login as security.

## Run locally
1. Download and extract the ZIP.
2. Open `index.html` in a modern browser.
3. Sign in with the demo credentials above.
4. Use the fictional sample records to test students, attendance, results and reports.

## Included
- Daystar Academy branded login page
- Dashboard, student directory, classes/streams
- School arrival and departure event log
- Separate home-arrival confirmation event
- Exam marks and sample grades
- Attendance/results CSV exports and print summary
- Responsive layout for phones and computers

## Data and safety limitations
- Records are stored in browser `localStorage`, on that device only.
- There is no server, shared database, real authentication, SMS/WhatsApp notification, GPS tracking, or automatic parent notification.
- Sample names and marks are fictional demo data. Clear them before using the system.
- A school departure does not prove a student reached home. Home-arrival events should be recorded only after genuine guardian or authorized transport/device confirmation.
- The sample grade bands are examples only; configure them to match the school's official grading policy.

## Before real school deployment
Build a backend (e.g. Node.js/Express), PostgreSQL database, secure staff accounts with hashed passwords and role permissions, server-side validation, HTTPS, audit logging, backups, and a consent-based guardian notification workflow. Follow applicable Kenyan data protection requirements for children's information. Never store real student data in a public repository or expose passwords/API keys in browser code.
