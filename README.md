# Capital Support v2 — Loan Management System

A modern, fast, and intuitive loan management system built with Node.js and PostgreSQL. Manage customers, loans, and payments all in one place with a beautiful, responsive interface. Data persists across redeploys via Render-managed PostgreSQL.

![Node.js](https://img.shields.io/badge/Node.js-20+-green)
![PostgreSQL](https://img.shields.io/badge/Database-PostgreSQL-blue)
![License](https://img.shields.io/badge/License-MIT-blue)
![Render](https://img.shields.io/badge/Deploy-Render-47004b)

## Features

- 🔐 **User Authentication**: Secure session-based auth with CSRF protection, rate limiting, and HttpOnly cookies
- 👥 **Customer Management**: Create, read, update, and delete customer profiles
- 💰 **Loan Management**: Track loans with interest rates, terms, and principal remaining
- 📊 **Payment Tracking**: Record repayments, auto-reduce principal, track loan status (open/closed)
- 📈 **Dashboard**: Customer count, active loans, outstanding balance, total paid
- 🎨 **Modern UI**: Responsive design with sidebar navigation, stats cards, data tables, modal forms, and toast notifications
- 📱 **Mobile Friendly**: Collapsible sidebar and mobile-optimized layout
- 🛡️ **Security Headers**: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy

## Tech Stack

**Backend:**
- [Node.js](https://nodejs.org/) - Runtime (v20+)
- [`pg`](https://github.com/brianc/node-postgres) (node-postgres) - PostgreSQL client
- [`node:http`](https://nodejs.org/api/http.html) - Built-in HTTP server (no Express)
- [`node:crypto`](https://nodejs.org/api/crypto.html) - PBKDF2 password hashing, CSRF tokens, session IDs

**Database:** PostgreSQL (managed, Render-ready — data persists across redeploys)

**Frontend:** Vanilla JavaScript, HTML5, CSS3 (no framework dependencies)

**Deploy:** Render-ready (`render.yaml` included)

## Quick Start

### Prerequisites
- Node.js 20+
- Git

### Installation

1. **Clone the repository**
```bash
git clone https://github.com/YOUR_USERNAME/Capital-Support-v2.git
cd Capital-Support-v2
```

2. **Install dependencies**
```bash
npm install
```

3. **Run the server**
```bash
npm start
# or
PORT=3000 npm start
```

4. **Access the app**
- Open browser: `http://localhost:10000` (or your PORT)

## Usage

### Creating an Account
1. Navigate to the registration tab
2. Enter your full name, email, and password (min 8 characters)
3. Click "Create Account"

### Signing In
1. Enter your email and password
2. Click "Sign in"

### Adding a Customer
1. Sign in to your account
2. Click "+ Add Customer" button
3. Fill in customer details: Full Name, Phone, Address, Notes
4. Click "Save Customer"

### Creating a Loan
1. Go to the Loans section
2. Click "+ New Loan"
3. Select a customer, enter amount, interest rate, and term (months)
4. Click "Create Loan"

### Recording Payments
1. Go to the Payments section
2. Click "+ Record Payment"
3. Select a loan and enter payment amount
4. System automatically reduces principal remaining

## Project Structure

```
Capital-Support-v2/
├── db/
│   └── schema.sql          # PostgreSQL schema (users, sessions, customers, loans, payments)
├── public/
│   └── index.html          # Single-page frontend (auth + app shell + CRUD UI)
├── server.js               # Node.js HTTP server, API routes, auth, static serving
├── package.json            # Node.js project config (start: node server.js)
├── render.yaml             # Render deployment configuration
├── .env.example            # Environment variables template
├── .gitignore              # Git ignore rules
├── LICENSE                 # MIT License
├── CONTRIBUTING.md         # Contribution guidelines
└── README.md               # This file
```

## Database Schema

### Users
- id (SERIAL PK)
- email (TEXT, unique)
- name (TEXT)
- password_hash (TEXT)
- created_at (TIMESTAMP)

### Sessions
- id (TEXT PK)
- user_id (FK → users)
- csrf_token (TEXT)
- expires_at
- created_at

### Customers
- id (INTEGER PK)
- user_id (FK → users)
- name (TEXT)
- phone, address, notes (TEXT)
- created_at

### Loans
- id (INTEGER PK)
- user_id, customer_id (FKs)
- amount, interest_rate, term_months
- principal_remaining, total_paid, payments_made
- is_closed, created_at

### Payments
- id (INTEGER PK)
- loan_id (FK → loans)
- amount, interest_portion, principal_portion
- payment_date, created_at

## API Endpoints

All endpoints require authentication (session cookie) except `/api/auth/*` and `/api/health`.

### Authentication
```
POST   /api/auth/register   - Create account (returns session cookie)
POST   /api/auth/login      - Sign in (returns session cookie)
POST   /api/auth/logout     - Sign out (clears session)
GET    /api/auth/me         - Get current user
```

### Customers
```
GET    /api/customers       - List customers
POST   /api/customers       - Create customer
GET    /api/customers/:id   - Get customer
PUT    /api/customers/:id   - Update customer
DELETE /api/customers/:id   - Delete customer
```

### Loans
```
GET    /api/loans           - List loans (with customer name)
POST   /api/loans           - Create loan
GET    /api/loans/:id       - Get loan
PUT    /api/loans/:id       - Update loan
DELETE /api/loans/:id       - Delete loan
```

### Payments
```
GET    /api/payments        - List payments (?loan_id= filter)
POST   /api/payments        - Record payment
DELETE /api/payments/:id    - Delete payment
```

### Dashboard
```
GET    /api/dashboard       - Stats (customers, loans, active, outstanding, paid)
GET    /api/health          - Health check
```

All state-changing requests require an `X-CSRF-Token` header matching the `capital_csrf` cookie.

### Environment Variables

```env
PORT=10000
DATABASE_URL=postgresql://user:password@host:5432/dbname  # From your Render PostgreSQL service
SESSION_SECRET=change-me-in-production-min-32-chars
SESSION_TTL_DAYS=7
NODE_ENV=production
```

## Deployment

### Deploy to Render (Free)

1. **Create GitHub repository**
```bash
git add .
git commit -m "Initial commit"
git push origin main
```

2. **Create Render PostgreSQL Database**
   - Render Dashboard → **New > PostgreSQL Database**
   - Copy the `External Database URL` (`DATABASE_URL`) from the Connect tab

3. **Create Render account** → https://render.com

4. **Create Web Service**
   - Connect GitHub repository (`Capital-Support-v2`)
   - Build Command: `npm install`
   - Start Command: `npm start`
   - Runtime: Node
   - Select Free plan

5. **Add Environment Variables** in your web service settings:
   - `DATABASE_URL` = the Postgres connection string from step 2
   - `SESSION_SECRET` = a random 32+ character string
   - `NODE_ENV` = `production`

6. **Deploy**
   - Click "Create Web Service"
   - Wait for deployment to complete
   - Access your app at the provided Render URL

⚠️ **Free tier note**: Apps spin down after inactivity (take ~30s to wake up). Data persists across redeploys via PostgreSQL.

## Security

- Passwords hashed with PBKDF2 (100,000 iterations, SHA-256)
- Session cookies: `HttpOnly`, `SameSite=Lax`, `Secure` in production
- CSRF protection on all state-changing endpoints
- Rate limiting (10 auth requests/min per IP)
- Sliding session expiration (7-day TTL, refreshed on activity)
- Session fixation protection (old sessions cleared on login)
- SQL injection protection via parameterized queries
- Security headers: CSP, X-Frame-Options: DENY, X-Content-Type-Options, Referrer-Policy

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Support

For issues, questions, or suggestions:
- Open an issue on GitHub
- Check existing documentation

## Roadmap

- [ ] Email verification system
- [ ] Password reset functionality
- [ ] Payment reminders
- [ ] Bulk customer import (CSV)
- [ ] Loan amortization schedules
- [ ] Advanced analytics dashboard
- [ ] Two-factor authentication

---

**Last Updated**: December 2026

For the latest version and updates, visit: https://github.com/YOUR_USERNAME/Capital-Support-v2
