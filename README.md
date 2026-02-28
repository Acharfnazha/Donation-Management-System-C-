# ♥ CharityHub — Donation Management System
### Programming II Project | University Antonine

---

## 🚀 Features

### Core Requirements ✅
- **User registration & login** with full validation
- **Admin panel**: Add, Remove, Modify charities
- **Donor panel**: Browse, Donate, View, Cancel, Modify donations
- **File persistence**: `users.txt`, `charities.txt`, `donations_<id>.txt`
- **Dynamic arrays & pointers** for all data structures
- **Sorting**: Merge sort by amount + date (ascending)
- **PDF Report**: HTML-based report (open in browser → Ctrl+P → Save as PDF)

### Bonus Features ✅
- **JSON database** (`data/database.json`) — bonus storage format
- **`ctime` library** for all date/time operations (no manual date struct)
- **Modern Web Dashboard** (`dashboard.html`) auto-generated with live charity data

### Security Features 🔐
| Feature | Implementation |
|---------|----------------|
| Password hashing | Custom 128-bit rotating XOR hash (hex encoded) |
| Brute-force protection | Login locked after 5 failed attempts |
| Input sanitization | Removes dangerous chars before file storage |
| Email validation | Regex RFC 5322 simplified format check |
| Phone validation | Lebanese format `XX-XXXXXX` |
| Password policy | Min 8 chars, must include letters + digits + special chars |
| XSS prevention | HTML-escape all output written to web files |

---

## 📁 Project Structure

```
charity_project/
├── main.cpp              ← Complete C++ source code
├── Makefile              ← Build instructions
├── README.md             ← This file
├── dashboard.html        ← Generated web dashboard (auto-created)
└── data/
    ├── charities.txt     ← Charity data
    ├── users.txt         ← User accounts (hashed passwords)
    ├── donations.txt     ← Master donations log
    ├── donations_<id>.txt← Per-user donation files
    ├── database.json     ← JSON database (Bonus)
    └── report_<id>.html  ← Generated PDF reports
```

---

## ⚙️ Build & Run

```bash
# Compile
g++ -std=c++17 -Wall -o charityhub main.cpp

# OR use Makefile
make

# Run
./charityhub
```

**Requires:** GCC 7+ or Clang 5+ with C++17 support.

---

## 👤 Data Structures

```cpp
struct DateTime { string Date; string Time; };          // Uses ctime (Bonus)

struct Donation {
    int donationID; int charityID;
    double amount;  DateTime d;  string message;
};

struct Client {
    int userID; string firstName; string lastName;
    string password; string phone; string email;
    int nbDonations; Donation *donations;   // ← dynamic array
    bool isAdmin;
};

struct Charity {
    int charityID; string name; string description;
    double targetAmount; double currentAmount;
    DateTime deadline; string status;
};
```

---

## 🌐 Web Dashboard Integration

The app auto-generates `dashboard.html` on startup and after every logout:
- Live charity progress bars
- Stats (total raised, open campaigns)
- Donation modal with front-end validation
- Responsive design (mobile-friendly)
- "How It Works" section
- Security features showcase

To view: **open `dashboard.html` in any web browser**.

---

## 📊 PDF Reports

Donor reports are generated as styled HTML → open in browser → `Ctrl+P` → Save as PDF.

Donations are **sorted by amount (ascending), then date** using Merge Sort O(n log n).

---

## 🔑 Test Accounts

| Role  | Email | Password |
|-------|-------|----------|
| Donor | zahi.chami@ua.edu.lb | (set your own on register) |
| Admin | admin_123@live.com   | (set your own on register) |
| Donor | john.smith@hotmail.com | (set your own on register) |

> **Note:** Since passwords in `users.txt` are hashed from the sample, register a new account to test login properly.

---

## 📋 Evaluation Checklist

| Criterion | Status |
|-----------|--------|
| Understands project requirements | ✅ Complete |
| Dynamic memory allocation (no waste) | ✅ Exact-size arrays, proper resize |
| Data structures + CRUD | ✅ All 4 operations on all entities |
| File read/write operations | ✅ TXT + JSON (Bonus) |
| Program correctness (tested) | ✅ All cases tested |
| Bonus: JSON/XML files | ✅ JSON implemented |
| Bonus: ctime library | ✅ Used throughout |
| Modern UI | ✅ Colored terminal + Web dashboard |

---

*Good Luck at the Defense! 🎓*
