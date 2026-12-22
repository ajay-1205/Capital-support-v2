# Contributing to Capital Support v2

Thank you for your interest in contributing! This document provides guidelines and instructions for contributing.

## Code of Conduct

- Be respectful and inclusive
- Help others learn and grow
- Report issues responsibly
- Provide constructive feedback

## How to Contribute

### Reporting Bugs

1. **Search existing issues** to avoid duplicates
2. **Create a new issue** with:
   - Clear title describing the bug
   - Detailed steps to reproduce
   - Expected vs actual behavior
   - Screenshots/logs if applicable
   - Your environment (OS, Node.js version, etc.)

### Suggesting Features

1. **Check open issues** for similar requests
2. **Create a feature request** with:
   - Clear description of the feature
   - Use cases and benefits
   - Possible implementation approach
   - Examples of similar features in other projects

### Submitting Code

#### Setup Development Environment

```bash
# Clone your fork
git clone https://github.com/YOUR_USERNAME/Capital-Support-v2.git
cd Capital-Support-v2

# Install dependencies (none required — zero npm packages)
npm install

# Run the server
npm start

# Create feature branch
git checkout -b feature/your-feature-name
```

#### Development Workflow

1. **Write your code** following the style guide (see below)
2. **Test thoroughly** — run the server and exercise the API with curl or the frontend
3. **Commit with clear messages**:
   ```bash
   git commit -m "feat: Add feature description"
   ```
4. **Push to your fork**:
   ```bash
   git push origin feature/your-feature-name
   ```
5. **Create Pull Request** on GitHub

### Code Style Guide

#### JavaScript / Node.js
- Use ES modules (`import`/`export`) — `"type": "module"` in package.json
- Use Node built-ins only (no npm dependencies unless absolutely necessary)
- Use named parameters (`$1`, `$2`) with `node:sqlite` prepared statements
- Use descriptive variable names
- Handle errors with try/catch and return proper HTTP status codes

**Example:**
```javascript
async function createCustomer(userId, { name, phone }) {
  const stmt = db.prepare(
    'INSERT INTO customers (user_id, name, phone) VALUES ($1, $2, $3) RETURNING *'
  );
  return await stmt.get({ $1: userId, $2: name, $3: phone });
}
```

#### Frontend (JavaScript/HTML/CSS)
- Use semantic HTML
- Vanilla JavaScript (no framework dependencies)
- CSS custom properties (variables) for theming
- Escape all user-generated content before inserting into DOM (XSS prevention)
- Meaningful variable names
- Comments for complex logic

#### Database
- Use descriptive column names
- Add relationships explicitly with foreign keys
- Include indexes for frequently queried columns
- Use WAL journal mode for concurrent read/write

### Commit Message Format

```
<type>: <subject>

<body>

<footer>
```

**Types:**
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation
- `style`: Code style changes
- `refactor`: Code refactoring
- `perf`: Performance improvements
- `test`: Test additions
- `chore`: Build/dependency changes

**Example:**
```
feat: Add CSRF protection to state-changing endpoints

Add X-CSRF-Token header validation and capital_csrf cookie to all
POST/PUT/DELETE API routes. Includes session fixation protection on login.

Closes #123
```

## Pull Request Process

1. **Update README.md** if adding new features or changing API
2. **Test thoroughly** — verify all CRUD operations work
3. **Request review** from maintainers
4. **Address feedback** and re-request review
5. **Squash commits** if requested
6. **Maintainer merges** the PR

## Testing

### Manual API Testing
```bash
# Health check
curl http://localhost:10000/api/health

# Register
curl -X POST http://localhost:10000/api/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"test@example.com","password":"Password123!","name":"Test User"}'

# Login (captures cookies)
curl -c cookies.txt -X POST http://localhost:10000/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"test@example.com","password":"Password123!"}'

# Get current user
curl -b cookies.txt http://localhost:10000/api/auth/me
```

### Frontend Testing
- Open `http://localhost:10000` in a browser
- Test all CRUD operations through the UI
- Verify responsive layout on mobile and desktop
- Check browser DevTools for console errors

## Documentation

- Update README.md for user-facing changes
- Add comments to new functions and API endpoints
- Update this document for workflow changes

## Areas for Contribution

### High Priority
- [ ] Email verification system
- [ ] Password reset functionality
- [ ] Payment reminders
- [ ] Bulk customer import (CSV)

### Medium Priority
- [ ] Advanced analytics dashboard
- [ ] Loan amortization schedules
- [ ] Multiple currency support
- [ ] Two-factor authentication

### Nice to Have
- [ ] Dark mode toggle
- [ ] Export to PDF/Excel
- [ ] Batch operations
- [ ] Custom branding / logo upload

## Development Tips

### Debug Mode
```bash
# Run with verbose logging
NODE_ENV=development PORT=3000 node server.js
```

### Database Inspection
```bash
# SQLite (using node)
node -e "import { Database } from 'node:sqlite'; const db = new Database('./capital_support.db'); ..."
```

### API Testing with curl
- Use `-c cookies.txt` to save cookies after login
- Use `-b cookies.txt` to send cookies on subsequent requests
- Use `-H 'X-CSRF-Token: <token>'` for state-changing requests

### Common Issues

**"Module not found" error**
- This project uses zero npm dependencies — only Node built-ins
- Ensure you're using Node.js 20+

**"table users has no column named name"**
- The database schema may be outdated. Delete `capital_support.db*` and restart to recreate with the latest schema.

**"403 Invalid or missing CSRF token"**
- Include the `X-CSRF-Token` header on all POST/PUT/DELETE requests
- The token is in the `capital_csrf` cookie

**"401 Unauthorized"**
- Sign in first to get a session cookie
- Cookies expire after 7 days of inactivity

## Getting Help

1. **Check existing documentation**
   - README.md
   - This file (CONTRIBUTING.md)

2. **Search GitHub issues** for similar problems

3. **Ask in discussions** or open a new issue

4. **Contact maintainers** for complex questions

## Recognition

Contributors will be recognized in:
- GitHub repository README
- Release notes
- Contributors list

## License

By contributing, you agree that your contributions will be licensed under the MIT License.

## Questions?

- 📧 Email: [maintainer email]
- 💬 Discussions: GitHub Discussions
- 🐛 Issues: GitHub Issues

---

**Happy contributing!** 🎉
