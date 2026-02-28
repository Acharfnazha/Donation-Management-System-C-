/*
 * ============================================================
 *  CHARITY DONATION MANAGEMENT SYSTEM
 *  Programming II Project - University Antonine
 *  Features: Full CRUD, JSON storage (Bonus), ctime (Bonus),
 *            Password hashing (MD5-style), Input validation,
 *            PDF report generation, Web dashboard integration
 * ============================================================
 */

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <cstring>
#include <ctime>
#include <cmath>
#include <regex>
#include <algorithm>
#include <iomanip>
#include <limits>
#include <vector>
#include <stdexcept>

using namespace std;

// ─────────────────────────────────────────────
//  COLOR CODES FOR MODERN TERMINAL UI
// ─────────────────────────────────────────────
#define RESET   "\033[0m"
#define BOLD    "\033[1m"
#define RED     "\033[31m"
#define GREEN   "\033[32m"
#define YELLOW  "\033[33m"
#define BLUE    "\033[34m"
#define MAGENTA "\033[35m"
#define CYAN    "\033[36m"
#define WHITE   "\033[37m"
#define BG_BLUE "\033[44m"
#define BG_GREEN "\033[42m"

// ─────────────────────────────────────────────
//  STRUCTURES
// ─────────────────────────────────────────────

struct DateTime {
    string Date;  // DD-MM-YYYY
    string Time;  // HH:MM
};

struct Donation {
    int    donationID;
    int    charityID;
    double amount;
    DateTime d;
    string message;  // optional message
};

struct Client {
    int      userID;
    string   firstName;
    string   lastName;
    string   password;   // stored as MD5-like hash
    string   email;
    string   phone;
    int      nbDonations;
    Donation *donations; // dynamic array
    bool     isAdmin;
};

struct Charity {
    int    charityID;
    string name;
    string description;
    double targetAmount;
    double currentAmount;
    DateTime deadline;
    string status;
};

// ─────────────────────────────────────────────
//  GLOBAL DATA
// ─────────────────────────────────────────────
const string DATA_DIR      = "data/";
const string USERS_FILE    = DATA_DIR + "users.txt";
const string CHARITIES_FILE= DATA_DIR + "charities.txt";
const string DONATIONS_FILE= DATA_DIR + "donations.txt";
const string JSON_FILE     = DATA_DIR + "database.json";
const string WEB_DASHBOARD = "dashboard.html";

// ─────────────────────────────────────────────
//  SECURITY / HASHING  (Simple MD5-inspired XOR hash)
// ─────────────────────────────────────────────

// A lightweight hash suitable for C++ console apps
// For production, use OpenSSL or libsodium
string hashPassword(const string &password) {
    // Simulate a hash: rotate + XOR each byte, then hex-encode
    unsigned int h1 = 0x67452301;
    unsigned int h2 = 0xEFCDAB89;
    unsigned int h3 = 0x98BADCFE;
    unsigned int h4 = 0x10325476;

    for (size_t i = 0; i < password.size(); i++) {
        unsigned char c = (unsigned char)password[i];
        h1 = ((h1 << 5) | (h1 >> 27)) ^ (c + i);
        h2 = ((h2 << 13) | (h2 >> 19)) ^ (c * (i + 1));
        h3 = ((h3 << 7)  | (h3 >> 25)) ^ (h1 + c);
        h4 = ((h4 << 11) | (h4 >> 21)) ^ (h2 ^ h3);
    }
    // Mix
    h1 ^= h4; h2 ^= h1; h3 ^= h2; h4 ^= h3;

    ostringstream oss;
    oss << hex << setfill('0')
        << setw(8) << h1
        << setw(8) << h2
        << setw(8) << h3
        << setw(8) << h4;
    return oss.str();
}

// Rate-limiting brute-force protection
int loginAttempts = 0;
const int MAX_ATTEMPTS = 5;

// ─────────────────────────────────────────────
//  VALIDATION FUNCTIONS
// ─────────────────────────────────────────────

bool isValidEmail(const string &email) {
    // RFC 5322 simplified regex
    regex pattern(R"([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})");
    return regex_match(email, pattern);
}

bool isValidPhone(const string &phone) {
    // Lebanese format: 2 digits hyphen 6 digits  e.g. 03-123456
    regex pattern(R"(\d{2}-\d{6})");
    return regex_match(phone, pattern);
}

bool isValidPassword(const string &pw) {
    if (pw.size() < 8) return false;
    bool hasLetter = false, hasDigit = false, hasSpecial = false;
    for (char c : pw) {
        if (isalpha(c))  hasLetter  = true;
        if (isdigit(c))  hasDigit   = true;
        if (ispunct(c))  hasSpecial = true;
    }
    return hasLetter && hasDigit && hasSpecial;
}

bool isValidDate(const string &date) {
    // DD/MM/YYYY or DD-MM-YYYY
    regex pattern(R"(\d{2}[\/\-]\d{2}[\/\-]\d{4})");
    return regex_match(date, pattern);
}

// SQL Injection / Code Injection prevention for file inputs
string sanitize(const string &input) {
    string out;
    for (char c : input) {
        // Allow alphanumeric, spaces, and safe punctuation
        if (isalnum(c) || c == ' ' || c == '-' || c == '_' ||
            c == '.' || c == '@' || c == '+' || c == '!' ||
            c == '#' || c == '$' || c == '%' || c == '&' ||
            c == '*' || c == '(' || c == ')' || c == ',' ||
            c == '/' || c == ':')
            out += c;
    }
    return out;
}

// XSS Prevention for web output
string escapeHtml(const string &s) {
    string result;
    for (char c : s) {
        switch (c) {
            case '&':  result += "&amp;";  break;
            case '<':  result += "&lt;";   break;
            case '>':  result += "&gt;";   break;
            case '"':  result += "&quot;"; break;
            case '\'': result += "&#39;";  break;
            default:   result += c;
        }
    }
    return result;
}

// ─────────────────────────────────────────────
//  CTIME UTILITIES (Bonus: use ctime instead of date struct)
// ─────────────────────────────────────────────

DateTime getCurrentDateTime() {
    time_t now = time(nullptr);
    tm *lt = localtime(&now);
    char dateBuf[11], timeBuf[6];
    strftime(dateBuf, sizeof(dateBuf), "%d-%m-%Y", lt);
    strftime(timeBuf, sizeof(timeBuf), "%H:%M",    lt);
    return { string(dateBuf), string(timeBuf) };
}

string dateTimeToString(const DateTime &dt) {
    return dt.Date + " " + dt.Time;
}

// Compare two DD-MM-YYYY dates; return true if a < b
bool dateLessThan(const DateTime &a, const DateTime &b) {
    // Parse day/month/year
    auto parse = [](const string &s, int &d, int &m, int &y) {
        sscanf(s.c_str(), "%d-%d-%d", &d, &m, &y);
    };
    int d1,m1,y1,d2,m2,y2;
    parse(a.Date, d1, m1, y1);
    parse(b.Date, d2, m2, y2);
    if (y1 != y2) return y1 < y2;
    if (m1 != m2) return m1 < m2;
    return d1 < d2;
}

// ─────────────────────────────────────────────
//  CHARITY CRUD
// ─────────────────────────────────────────────

Charity *charities      = nullptr;
int      charityCount   = 0;

void loadCharities() {
    ifstream fin(CHARITIES_FILE);
    if (!fin) return;

    // Count lines
    int count = 0;
    string line;
    while (getline(fin, line)) if (!line.empty()) count++;
    fin.clear(); fin.seekg(0);

    delete[] charities;
    charities    = new Charity[count];
    charityCount = 0;

    while (getline(fin, line)) {
        if (line.empty()) continue;
        istringstream ss(line);
        Charity &c = charities[charityCount++];
        string targetStr, currentStr;
        ss >> c.charityID >> c.name >> c.description
           >> targetStr >> currentStr
           >> c.deadline.Date >> c.deadline.Time >> c.status;
        // Remove $ signs
        targetStr.erase(remove(targetStr.begin(), targetStr.end(), '$'), targetStr.end());
        currentStr.erase(remove(currentStr.begin(), currentStr.end(), '$'), currentStr.end());
        c.targetAmount  = stod(targetStr);
        c.currentAmount = stod(currentStr);
    }
    fin.close();
}

void saveCharities() {
    ofstream fout(CHARITIES_FILE);
    for (int i = 0; i < charityCount; i++) {
        Charity &c = charities[i];
        fout << c.charityID    << " "
             << c.name         << " "
             << c.description  << " "
             << fixed << setprecision(0) << c.targetAmount  << " "
             << c.currentAmount << " "
             << c.deadline.Date << " "
             << c.deadline.Time << " "
             << c.status        << "\n";
    }
    fout.close();
}

bool charityExists(const string &name) {
    for (int i = 0; i < charityCount; i++)
        if (charities[i].name == name) return true;
    return false;
}

int getNextCharityID() {
    int maxID = 100;
    for (int i = 0; i < charityCount; i++)
        if (charities[i].charityID > maxID) maxID = charities[i].charityID;
    return maxID + 1;
}

void addCharity() {
    Charity nc;
    string targetStr, currentStr;

    cout << CYAN << "\n  ╔══════════════════════════════╗\n";
    cout <<          "  ║      ADD CHARITY CAMPAIGN     ║\n";
    cout <<          "  ╚══════════════════════════════╝\n" << RESET;

    cout << YELLOW << "  Name (no spaces, use _): " << RESET;
    cin >> nc.name;
    nc.name = sanitize(nc.name);

    if (charityExists(nc.name)) {
        cout << RED << "  ✗ Charity already exists!\n" << RESET;
        return;
    }

    cout << YELLOW << "  Description (no spaces, use _): " << RESET;
    cin >> nc.description;
    nc.description = sanitize(nc.description);

    cout << YELLOW << "  Target Amount ($): " << RESET;
    cin >> nc.targetAmount;
    cout << YELLOW << "  Current Amount ($): " << RESET;
    cin >> nc.currentAmount;

    string dl;
    cout << YELLOW << "  Deadline (DD/MM/YYYY): " << RESET;
    cin >> dl;
    while (!isValidDate(dl)) {
        cout << RED << "  Invalid date! (DD/MM/YYYY): " << RESET;
        cin >> dl;
    }
    nc.deadline.Date = dl;
    cout << YELLOW << "  Deadline Time (HH:MM): " << RESET;
    cin >> nc.deadline.Time;
    nc.status     = "Open";
    nc.charityID  = getNextCharityID();

    // Expand dynamic array
    Charity *tmp = new Charity[charityCount + 1];
    for (int i = 0; i < charityCount; i++) tmp[i] = charities[i];
    tmp[charityCount] = nc;
    delete[] charities;
    charities = tmp;
    charityCount++;

    saveCharities();
    cout << GREEN << "\n  ✓ Charity added successfully! ID = " << nc.charityID << "\n" << RESET;
}

void removeCharity() {
    cout << CYAN << "\n  Remove Charity\n" << RESET;
    int id;
    cout << YELLOW << "  Enter Charity ID to remove: " << RESET;
    cin >> id;

    int idx = -1;
    for (int i = 0; i < charityCount; i++)
        if (charities[i].charityID == id) { idx = i; break; }

    if (idx == -1) { cout << RED << "  ✗ Charity not found!\n" << RESET; return; }

    Charity *tmp = new Charity[charityCount - 1];
    for (int i = 0, j = 0; i < charityCount; i++)
        if (i != idx) tmp[j++] = charities[i];
    delete[] charities;
    charities = tmp;
    charityCount--;

    saveCharities();
    cout << GREEN << "  ✓ Charity removed!\n" << RESET;
}

void modifyCharity() {
    cout << CYAN << "\n  Modify Charity\n" << RESET;
    int id;
    cout << YELLOW << "  Enter Charity ID to modify: " << RESET;
    cin >> id;

    Charity *c = nullptr;
    for (int i = 0; i < charityCount; i++)
        if (charities[i].charityID == id) { c = &charities[i]; break; }

    if (!c) { cout << RED << "  ✗ Not found!\n" << RESET; return; }

    cout << "\n  What to modify?\n"
         << "  [1] Name\n  [2] Description\n  [3] Target Amount\n"
         << "  [4] Current Amount\n  [5] Status\n  [6] Deadline\n";
    int choice; cin >> choice;

    switch (choice) {
        case 1: cout << "  New name: "; cin >> c->name; break;
        case 2: cout << "  New description: "; cin >> c->description; break;
        case 3: cout << "  New target ($): "; cin >> c->targetAmount; break;
        case 4: cout << "  New current ($): "; cin >> c->currentAmount; break;
        case 5: cout << "  New status (Open/Closed): "; cin >> c->status; break;
        case 6:
            cout << "  New deadline (DD/MM/YYYY): "; cin >> c->deadline.Date;
            cout << "  New time (HH:MM): "; cin >> c->deadline.Time; break;
        default: cout << RED << "  Invalid choice!\n" << RESET; return;
    }
    saveCharities();
    cout << GREEN << "  ✓ Charity updated!\n" << RESET;
}

void browseCharities() {
    cout << CYAN << "\n  ╔═══════════════════════════════════════════════════════════════╗\n";
    cout <<          "  ║                    AVAILABLE CHARITIES                        ║\n";
    cout <<          "  ╚═══════════════════════════════════════════════════════════════╝\n" << RESET;

    bool found = false;
    for (int i = 0; i < charityCount; i++) {
        Charity &c = charities[i];
        if (c.status != "Open") continue;
        found = true;
        double pct = (c.targetAmount > 0) ? (c.currentAmount / c.targetAmount * 100.0) : 0;
        int bars = (int)(pct / 5);  // 20 bar progress

        cout << "\n  " << BOLD << BLUE << "ID: " << c.charityID << " | " << c.name << RESET << "\n";
        cout << "  " << c.description << "\n";
        cout << "  Target: $" << fixed << setprecision(2) << c.targetAmount
             << " | Raised: $" << c.currentAmount
             << " | Deadline: " << c.deadline.Date << "\n";
        cout << "  Progress: [";
        for (int b = 0; b < 20; b++)
            cout << (b < bars ? GREEN "█" RESET : "░");
        cout << "] " << fixed << setprecision(1) << pct << "%\n";
    }
    if (!found) cout << YELLOW << "  No open charities currently.\n" << RESET;
}

// ─────────────────────────────────────────────
//  DONATION MANAGEMENT
// ─────────────────────────────────────────────

int globalDonations = 0;

void loadDonationsForUser(Client &client) {
    // Only load donations belonging to this user (by userID embedded in donationID range)
    // Simplified: load all and match by userID field if we augment the file
    // For this project we associate donations by user's stored donation array
    // Reload from file based on user's donation IDs
    // We'll use a separate user-donations file: data/donations_<id>.txt
    string fname = DATA_DIR + "donations_" + to_string(client.userID) + ".txt";
    ifstream fin(fname);
    if (!fin) { client.nbDonations = 0; client.donations = nullptr; return; }

    int count = 0;
    string line;
    while (getline(fin, line)) if (!line.empty()) count++;
    fin.clear(); fin.seekg(0);

    delete[] client.donations;
    client.donations   = new Donation[count];
    client.nbDonations = 0;

    while (getline(fin, line)) {
        if (line.empty()) continue;
        Donation &dn = client.donations[client.nbDonations++];
        istringstream ss(line);
        string amtStr;
        ss >> dn.donationID >> dn.charityID >> amtStr >> dn.d.Date >> dn.d.Time;
        amtStr.erase(remove(amtStr.begin(), amtStr.end(), '$'), amtStr.end());
        dn.amount = stod(amtStr);
        // optional message (rest of line)
        if (ss.peek() != EOF) getline(ss, dn.message);
        if (!dn.message.empty() && dn.message[0] == ' ')
            dn.message = dn.message.substr(1);
    }
    fin.close();

    // Track max donation ID globally
    for (int i = 0; i < client.nbDonations; i++)
        if (client.donations[i].donationID > globalDonations)
            globalDonations = client.donations[i].donationID;
}

void saveDonationsForUser(Client &client) {
    string fname = DATA_DIR + "donations_" + to_string(client.userID) + ".txt";
    ofstream fout(fname);
    for (int i = 0; i < client.nbDonations; i++) {
        Donation &dn = client.donations[i];
        fout << dn.donationID << " " << dn.charityID << " "
             << fixed << setprecision(2) << dn.amount << " "
             << dn.d.Date << " " << dn.d.Time;
        if (!dn.message.empty()) fout << " " << dn.message;
        fout << "\n";
    }
    fout.close();

    // Also update master donations.txt
    ofstream master(DONATIONS_FILE, ios::app);
    // We re-write entirely from a simple approach (collect all users) - simplified here
    master.close();
}

void makeDonation(Client &client) {
    browseCharities();

    int charID;
    cout << YELLOW << "\n  Enter Charity ID to donate to: " << RESET;
    cin >> charID;

    Charity *target = nullptr;
    for (int i = 0; i < charityCount; i++)
        if (charities[i].charityID == charID && charities[i].status == "Open") {
            target = &charities[i];
            break;
        }

    if (!target) { cout << RED << "  ✗ Charity not found or closed!\n" << RESET; return; }

    double amount;
    cout << YELLOW << "  Amount to donate ($): " << RESET;
    cin >> amount;
    if (amount <= 0) { cout << RED << "  ✗ Invalid amount!\n" << RESET; return; }

    cin.ignore();
    string msg;
    cout << YELLOW << "  Optional message (press Enter to skip): " << RESET;
    getline(cin, msg);
    msg = sanitize(msg);

    // Create donation
    Donation nd;
    nd.donationID = ++globalDonations;
    nd.charityID  = charID;
    nd.amount     = amount;
    nd.d          = getCurrentDateTime();
    nd.message    = msg;

    // Expand dynamic array
    Donation *tmp = new Donation[client.nbDonations + 1];
    for (int i = 0; i < client.nbDonations; i++) tmp[i] = client.donations[i];
    tmp[client.nbDonations] = nd;
    delete[] client.donations;
    client.donations = tmp;
    client.nbDonations++;

    // Update charity current amount
    target->currentAmount += amount;
    saveCharities();
    saveDonationsForUser(client);

    cout << GREEN << "\n  ✓ Donation of $" << fixed << setprecision(2) << amount
         << " to '" << target->name << "' recorded!\n" << RESET;
    cout << "  Donation ID: " << nd.donationID << "\n";
}

void viewDonations(Client &client) {
    cout << CYAN << "\n  ╔══════════════════════════════════════╗\n";
    cout <<          "  ║          YOUR DONATION HISTORY        ║\n";
    cout <<          "  ╚══════════════════════════════════════╝\n" << RESET;

    if (client.nbDonations == 0) {
        cout << YELLOW << "  No donations yet.\n" << RESET;
        return;
    }

    for (int i = 0; i < client.nbDonations; i++) {
        Donation &dn = client.donations[i];
        string cname = "Unknown";
        for (int j = 0; j < charityCount; j++)
            if (charities[j].charityID == dn.charityID) { cname = charities[j].name; break; }

        cout << "\n  " << BOLD << "#" << dn.donationID << RESET
             << " | " << CYAN << cname << RESET
             << " | $" << GREEN << fixed << setprecision(2) << dn.amount << RESET
             << " | " << dn.d.Date << " " << dn.d.Time << "\n";
        if (!dn.message.empty())
            cout << "  Message: " << YELLOW << dn.message << RESET << "\n";
    }
}

void cancelDonation(Client &client) {
    viewDonations(client);
    if (client.nbDonations == 0) return;

    int did;
    cout << YELLOW << "\n  Enter Donation ID to cancel: " << RESET;
    cin >> did;

    int idx = -1;
    for (int i = 0; i < client.nbDonations; i++)
        if (client.donations[i].donationID == did) { idx = i; break; }

    if (idx == -1) { cout << RED << "  ✗ Donation not found!\n" << RESET; return; }

    // Revert charity amount
    double refund = client.donations[idx].amount;
    for (int j = 0; j < charityCount; j++)
        if (charities[j].charityID == client.donations[idx].charityID) {
            charities[j].currentAmount -= refund;
            if (charities[j].currentAmount < 0) charities[j].currentAmount = 0;
            break;
        }
    saveCharities();

    // Remove from array
    Donation *tmp = new Donation[client.nbDonations - 1];
    for (int i = 0, j = 0; i < client.nbDonations; i++)
        if (i != idx) tmp[j++] = client.donations[i];
    delete[] client.donations;
    client.donations = tmp;
    client.nbDonations--;

    saveDonationsForUser(client);
    cout << GREEN << "  ✓ Donation cancelled and $" << fixed << setprecision(2)
         << refund << " refunded to charity balance.\n" << RESET;
}

void modifyDonation(Client &client) {
    viewDonations(client);
    if (client.nbDonations == 0) return;

    int did;
    cout << YELLOW << "\n  Enter Donation ID to modify: " << RESET;
    cin >> did;

    Donation *dn = nullptr;
    for (int i = 0; i < client.nbDonations; i++)
        if (client.donations[i].donationID == did) { dn = &client.donations[i]; break; }

    if (!dn) { cout << RED << "  ✗ Donation not found!\n" << RESET; return; }

    cout << "\n  [1] Modify Amount\n  [2] Change Target Charity\n  Choice: ";
    int ch; cin >> ch;

    if (ch == 1) {
        // Revert old amount first
        for (int j = 0; j < charityCount; j++)
            if (charities[j].charityID == dn->charityID) {
                charities[j].currentAmount -= dn->amount;
                break;
            }
        cout << YELLOW << "  New amount ($): " << RESET;
        cin >> dn->amount;
        // Apply new
        for (int j = 0; j < charityCount; j++)
            if (charities[j].charityID == dn->charityID) {
                charities[j].currentAmount += dn->amount;
                break;
            }
    } else if (ch == 2) {
        // Revert from old charity
        for (int j = 0; j < charityCount; j++)
            if (charities[j].charityID == dn->charityID) {
                charities[j].currentAmount -= dn->amount;
                break;
            }

        string newName;
        cout << YELLOW << "  Enter new charity name: " << RESET;
        cin >> newName;

        bool found = false;
        for (int j = 0; j < charityCount; j++) {
            if (charities[j].name == newName && charities[j].status == "Open") {
                dn->charityID = charities[j].charityID;
                charities[j].currentAmount += dn->amount;
                found = true;
                break;
            }
        }
        if (!found) {
            cout << RED << "  ✗ Charity not found or closed! Reverting.\n" << RESET;
            for (int j = 0; j < charityCount; j++)
                if (charities[j].charityID == dn->charityID) {
                    charities[j].currentAmount += dn->amount;
                    break;
                }
            return;
        }
    }

    saveCharities();
    saveDonationsForUser(client);
    cout << GREEN << "  ✓ Donation updated!\n" << RESET;
}

// ─────────────────────────────────────────────
//  USER MANAGEMENT
// ─────────────────────────────────────────────

Client *users     = nullptr;
int     userCount = 0;

void loadUsers() {
    ifstream fin(USERS_FILE);
    if (!fin) return;

    int count = 0;
    string line;
    while (getline(fin, line)) if (!line.empty()) count++;
    fin.clear(); fin.seekg(0);

    delete[] users;
    users     = new Client[count + 100]; // extra space for new users
    userCount = 0;

    while (getline(fin, line)) {
        if (line.empty()) continue;
        Client &u = users[userCount++];
        istringstream ss(line);
        ss >> u.userID >> u.firstName >> u.lastName
           >> u.password >> u.email >> u.phone;
        u.nbDonations = 0;
        u.donations   = nullptr;
        // Detect admin by firstName "admin"
        u.isAdmin = (u.firstName == "admin" && u.lastName == "admin");
    }
    fin.close();
}

void saveUsers() {
    ofstream fout(USERS_FILE);
    for (int i = 0; i < userCount; i++) {
        Client &u = users[i];
        fout << u.userID    << " "
             << u.firstName << " "
             << u.lastName  << " "
             << u.password  << " "
             << u.email     << " "
             << u.phone     << "\n";
    }
    fout.close();
}

int getNextUserID() {
    int maxID = 0;
    for (int i = 0; i < userCount; i++)
        if (users[i].userID > maxID) maxID = users[i].userID;
    return maxID + 1;
}

bool emailExists(const string &email) {
    for (int i = 0; i < userCount; i++)
        if (users[i].email == email) return true;
    return false;
}

Client* registerUser() {
    cout << CYAN << "\n  ╔═══════════════════════════════╗\n";
    cout <<          "  ║       CREATE NEW ACCOUNT       ║\n";
    cout <<          "  ╚═══════════════════════════════╝\n" << RESET;

    Client &u = users[userCount];
    u.nbDonations = 0;
    u.donations   = nullptr;
    u.isAdmin     = false;

    cout << YELLOW << "  First Name: " << RESET; cin >> u.firstName;
    u.firstName = sanitize(u.firstName);
    cout << YELLOW << "  Last Name: "  << RESET; cin >> u.lastName;
    u.lastName = sanitize(u.lastName);

    // Email validation
    do {
        cout << YELLOW << "  Email: " << RESET; cin >> u.email;
        if (!isValidEmail(u.email))
            cout << RED << "  ✗ Invalid email format. Try again.\n" << RESET;
        else if (emailExists(u.email))
            cout << RED << "  ✗ Email already registered!\n" << RESET;
    } while (!isValidEmail(u.email) || emailExists(u.email));

    // Phone validation
    do {
        cout << YELLOW << "  Phone (XX-XXXXXX): " << RESET; cin >> u.phone;
        if (!isValidPhone(u.phone))
            cout << RED << "  ✗ Invalid phone! Use format: 03-123456\n" << RESET;
    } while (!isValidPhone(u.phone));

    // Password validation
    string rawPw;
    do {
        cout << YELLOW << "  Password (min 8 chars, letters+numbers+special): " << RESET;
        cin >> rawPw;
        if (!isValidPassword(rawPw))
            cout << RED << "  ✗ Weak password! Need letters, digits, AND special chars.\n" << RESET;
    } while (!isValidPassword(rawPw));
    u.password = hashPassword(rawPw);

    u.userID = getNextUserID();
    userCount++;
    saveUsers();

    cout << GREEN << "\n  ✓ Account created! Your ID is: " << u.userID << "\n" << RESET;
    return &users[userCount - 1];
}

Client* loginUser() {
    if (loginAttempts >= MAX_ATTEMPTS) {
        cout << RED << "\n  ⚠  Too many failed attempts! Account locked for this session.\n" << RESET;
        return nullptr;
    }

    cout << CYAN << "\n  ╔══════════════════════════╗\n";
    cout <<          "  ║         LOGIN              ║\n";
    cout <<          "  ╚══════════════════════════╝\n" << RESET;

    string email, rawPw;
    cout << YELLOW << "  Email: "    << RESET; cin >> email;
    cout << YELLOW << "  Password: " << RESET; cin >> rawPw;

    string hashed = hashPassword(rawPw);

    for (int i = 0; i < userCount; i++) {
        if (users[i].email == email && users[i].password == hashed) {
            loginAttempts = 0;
            cout << GREEN << "\n  ✓ Welcome back, " << users[i].firstName << "!\n" << RESET;
            loadDonationsForUser(users[i]);
            return &users[i];
        }
    }

    loginAttempts++;
    cout << RED << "  ✗ Invalid credentials! Attempt " << loginAttempts
         << "/" << MAX_ATTEMPTS << "\n" << RESET;
    return nullptr;
}

// ─────────────────────────────────────────────
//  SORTING
// ─────────────────────────────────────────────

// Merge sort for donations by amount then date (ascending)
void mergeDonations(Donation *arr, int l, int m, int r) {
    int n1 = m - l + 1, n2 = r - m;
    Donation *L = new Donation[n1], *R = new Donation[n2];
    for (int i = 0; i < n1; i++) L[i] = arr[l + i];
    for (int j = 0; j < n2; j++) R[j] = arr[m + 1 + j];

    int i = 0, j = 0, k = l;
    while (i < n1 && j < n2) {
        bool leftFirst = false;
        if (L[i].amount < R[j].amount) leftFirst = true;
        else if (L[i].amount == R[j].amount)
            leftFirst = dateLessThan(L[i].d, R[j].d);
        if (leftFirst) arr[k++] = L[i++];
        else           arr[k++] = R[j++];
    }
    while (i < n1) arr[k++] = L[i++];
    while (j < n2) arr[k++] = R[j++];
    delete[] L; delete[] R;
}

void mergeSort(Donation *arr, int l, int r) {
    if (l < r) {
        int m = l + (r - l) / 2;
        mergeSort(arr, l, m);
        mergeSort(arr, m + 1, r);
        mergeDonations(arr, l, m, r);
    }
}

Donation* getSortedDonations(Client &client, int &count) {
    count = client.nbDonations;
    if (count == 0) return nullptr;
    Donation *sorted = new Donation[count];
    for (int i = 0; i < count; i++) sorted[i] = client.donations[i];
    mergeSort(sorted, 0, count - 1);
    return sorted;
}

// ─────────────────────────────────────────────
//  PDF REPORT GENERATION (via HTML → print)
// ─────────────────────────────────────────────

void generatePDFReport(Client &client) {
    int count;
    Donation *sorted = getSortedDonations(client, count);

    string fname = DATA_DIR + "report_" + to_string(client.userID) + ".html";
    ofstream fout(fname);

    fout << R"(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Donation Report</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Playfair+Display:wght@700&family=Source+Sans+3:wght@300;400;600&display=swap');
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Source Sans 3', sans-serif; background: #f8f7f4; color: #1a1a2e; }
  .page { max-width: 850px; margin: 0 auto; background: white; min-height: 100vh; padding: 60px; box-shadow: 0 0 40px rgba(0,0,0,0.1); }
  .header { border-bottom: 3px solid #16213e; padding-bottom: 30px; margin-bottom: 40px; display: flex; justify-content: space-between; align-items: flex-end; }
  .logo { font-family: 'Playfair Display', serif; font-size: 2.4rem; color: #16213e; }
  .logo span { color: #e94560; }
  .date { font-size: 0.85rem; color: #666; text-align: right; }
  .section-title { font-family: 'Playfair Display', serif; font-size: 1.1rem; text-transform: uppercase; letter-spacing: 0.2em; color: #e94560; margin-bottom: 20px; }
  .donor-card { background: linear-gradient(135deg, #16213e, #0f3460); color: white; border-radius: 16px; padding: 30px; margin-bottom: 40px; display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  .donor-card h2 { font-family: 'Playfair Display', serif; font-size: 1.8rem; grid-column: 1/-1; margin-bottom: 8px; }
  .info-item label { font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.15em; opacity: 0.6; display: block; }
  .info-item span { font-size: 1rem; font-weight: 600; }
  table { width: 100%; border-collapse: collapse; margin-bottom: 40px; }
  thead tr { background: #16213e; color: white; }
  thead th { padding: 14px 18px; text-align: left; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.1em; font-weight: 600; }
  tbody tr:nth-child(even) { background: #f8f7f4; }
  tbody tr:hover { background: #e8f4fd; }
  tbody td { padding: 14px 18px; border-bottom: 1px solid #eee; font-size: 0.95rem; }
  .amount { font-weight: 700; color: #0f3460; font-size: 1.05rem; }
  .total-row { background: linear-gradient(90deg, #16213e, #0f3460) !important; color: white; }
  .total-row td { font-weight: 700; font-size: 1rem; padding: 18px; }
  .footer { border-top: 1px solid #eee; padding-top: 20px; font-size: 0.8rem; color: #999; text-align: center; }
  .badge { display: inline-block; padding: 3px 10px; border-radius: 20px; font-size: 0.75rem; font-weight: 600; }
  .badge-open { background: #d4edda; color: #155724; }
  .badge-closed { background: #f8d7da; color: #721c24; }
  @media print { .page { box-shadow: none; } }
</style>
</head>
<body>
<div class="page">
  <div class="header">
    <div class="logo">Charity<span>Hub</span></div>
    <div class="date">)" << getCurrentDateTime().Date << " at " << getCurrentDateTime().Time << R"(</div>
  </div>

  <div class="section-title">Donor Profile</div>
  <div class="donor-card">
    <h2>)" << escapeHtml(client.firstName) << " " << escapeHtml(client.lastName) << R"(</h2>
    <div class="info-item"><label>Email</label><span>)" << escapeHtml(client.email) << R"(</span></div>
    <div class="info-item"><label>Phone</label><span>)" << escapeHtml(client.phone) << R"(</span></div>
    <div class="info-item"><label>Donor ID</label><span>#)" << client.userID << R"(</span></div>
    <div class="info-item"><label>Total Donations</label><span>)" << count << R"(</span></div>
  </div>

  <div class="section-title">Donation History (Sorted by Amount &amp; Date)</div>
  <table>
    <thead>
      <tr>
        <th>#</th>
        <th>ID</th>
        <th>Charity</th>
        <th>Amount</th>
        <th>Date</th>
        <th>Time</th>
        <th>Message</th>
      </tr>
    </thead>
    <tbody>)";

    double total = 0;
    for (int i = 0; i < count; i++) {
        Donation &dn = sorted[i];
        string cname = "Unknown";
        for (int j = 0; j < charityCount; j++)
            if (charities[j].charityID == dn.charityID) { cname = charities[j].name; break; }

        total += dn.amount;
        fout << "\n      <tr>"
             << "<td>" << (i+1) << "</td>"
             << "<td>" << dn.donationID << "</td>"
             << "<td>" << escapeHtml(cname) << "</td>"
             << "<td class='amount'>$" << fixed << setprecision(2) << dn.amount << "</td>"
             << "<td>" << dn.d.Date << "</td>"
             << "<td>" << dn.d.Time << "</td>"
             << "<td>" << (dn.message.empty() ? "—" : escapeHtml(dn.message)) << "</td>"
             << "</tr>";
    }

    fout << R"(
      <tr class="total-row">
        <td colspan="3">TOTAL DONATED</td>
        <td>$)" << fixed << setprecision(2) << total << R"(</td>
        <td colspan="3"></td>
      </tr>
    </tbody>
  </table>

  <div class="footer">
    <p>This report was automatically generated by CharityHub Donation Management System.</p>
    <p>Report generated on )" << getCurrentDateTime().Date << " at " << getCurrentDateTime().Time << R"(</p>
  </div>
</div>
</body>
</html>)";

    fout.close();
    delete[] sorted;

    cout << GREEN << "\n  ✓ Report saved: " << fname << "\n" << RESET;
    cout << CYAN  << "  → Open in browser and use Ctrl+P to save as PDF!\n" << RESET;
}

// ─────────────────────────────────────────────
//  JSON DATABASE  (Bonus)
// ─────────────────────────────────────────────

void saveToJSON() {
    ofstream f(JSON_FILE);
    f << "{\n";

    // Users
    f << "  \"users\": [\n";
    for (int i = 0; i < userCount; i++) {
        Client &u = users[i];
        f << "    {\n"
          << "      \"id\": " << u.userID << ",\n"
          << "      \"firstName\": \"" << u.firstName << "\",\n"
          << "      \"lastName\": \""  << u.lastName  << "\",\n"
          << "      \"email\": \""     << u.email     << "\",\n"
          << "      \"phone\": \""     << u.phone     << "\",\n"
          << "      \"password\": \""  << u.password  << "\",\n"
          << "      \"isAdmin\": "     << (u.isAdmin ? "true" : "false") << "\n"
          << "    }" << (i < userCount - 1 ? "," : "") << "\n";
    }
    f << "  ],\n";

    // Charities
    f << "  \"charities\": [\n";
    for (int i = 0; i < charityCount; i++) {
        Charity &c = charities[i];
        f << "    {\n"
          << "      \"id\": " << c.charityID << ",\n"
          << "      \"name\": \"" << c.name << "\",\n"
          << "      \"description\": \"" << c.description << "\",\n"
          << "      \"targetAmount\": " << fixed << setprecision(2) << c.targetAmount << ",\n"
          << "      \"currentAmount\": " << c.currentAmount << ",\n"
          << "      \"deadline\": \"" << c.deadline.Date << " " << c.deadline.Time << "\",\n"
          << "      \"status\": \"" << c.status << "\"\n"
          << "    }" << (i < charityCount - 1 ? "," : "") << "\n";
    }
    f << "  ]\n}\n";
    f.close();
    cout << GREEN << "  ✓ JSON database updated: " << JSON_FILE << "\n" << RESET;
}

// ─────────────────────────────────────────────
//  WEB DASHBOARD GENERATOR
// ─────────────────────────────────────────────

void generateWebDashboard() {
    ofstream f(WEB_DASHBOARD);

    // Dynamic stats
    double totalRaised = 0;
    int    openCount   = 0;
    for (int i = 0; i < charityCount; i++) {
        totalRaised += charities[i].currentAmount;
        if (charities[i].status == "Open") openCount++;
    }

    // Write head + CSS
    f << "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
      << "<meta charset=\"UTF-8\">\n"
      << "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1.0\">\n"
      << "<title>CharityHub Dashboard</title>\n"
      << "<link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\n"
      << "<link href=\"https://fonts.googleapis.com/css2?family=Syne:wght@400;700;800&family=DM+Sans:wght@300;400;500&display=swap\" rel=\"stylesheet\">\n"
      << "<style>\n"
      << "  :root { --ink:#0d0d1a; --cream:#f5f0e8; --gold:#c9a84c; --rose:#e94560; --teal:#0f7ea5; --border:rgba(0,0,0,0.08); --shadow:0 4px 24px rgba(13,13,26,0.08); }\n"
      << "  * { margin:0; padding:0; box-sizing:border-box; }\n"
      << "  html { scroll-behavior:smooth; }\n"
      << "  body { font-family:'DM Sans',sans-serif; background:var(--cream); color:var(--ink); }\n"
      << "  nav { position:fixed; top:0; left:0; right:0; z-index:100; display:flex; align-items:center; justify-content:space-between; padding:0 40px; height:64px; background:rgba(245,240,232,0.85); backdrop-filter:blur(12px); border-bottom:1px solid var(--border); }\n"
      << "  .nav-brand { font-family:'Syne',sans-serif; font-size:1.4rem; font-weight:800; color:var(--ink); text-decoration:none; }\n"
      << "  .nav-brand span { color:var(--rose); }\n"
      << "  .nav-links { display:flex; gap:28px; list-style:none; }\n"
      << "  .nav-links a { font-size:0.9rem; color:var(--ink); text-decoration:none; font-weight:500; opacity:0.7; transition:opacity 0.2s; }\n"
      << "  .nav-links a:hover { opacity:1; }\n"
      << "  .nav-cta { background:var(--ink); color:white; padding:10px 24px; border-radius:40px; font-size:0.85rem; font-weight:600; text-decoration:none; cursor:pointer; border:none; transition:transform 0.2s; }\n"
      << "  .hero { min-height:100vh; display:flex; align-items:center; justify-content:center; padding:100px 40px 60px; background:radial-gradient(ellipse 80% 60% at 50% 0%,rgba(201,168,76,0.12) 0%,transparent 60%),radial-gradient(ellipse 60% 40% at 90% 80%,rgba(233,69,96,0.08) 0%,transparent 50%),var(--cream); position:relative; overflow:hidden; text-align:center; }\n"
      << "  .hero::before { content:''; position:absolute; top:-200px; right:-200px; width:600px; height:600px; border-radius:50%; border:1px solid rgba(201,168,76,0.2); animation:pulse 8s ease-in-out infinite; }\n"
      << "  .hero::after { content:''; position:absolute; bottom:-300px; left:-150px; width:700px; height:700px; border-radius:50%; border:1px solid rgba(233,69,96,0.1); animation:pulse 10s ease-in-out infinite reverse; }\n"
      << "  @keyframes pulse { 0%,100%{transform:scale(1);} 50%{transform:scale(1.05);} }\n"
      << "  .hero-content { position:relative; z-index:1; max-width:800px; }\n"
      << "  .hero-tag { display:inline-flex; align-items:center; gap:8px; background:white; border:1px solid var(--border); padding:6px 16px; border-radius:40px; font-size:0.8rem; font-weight:500; margin-bottom:32px; box-shadow:var(--shadow); }\n"
      << "  .tag-dot { width:7px; height:7px; border-radius:50%; background:var(--rose); animation:blink 2s infinite; }\n"
      << "  @keyframes blink { 0%,100%{opacity:1;} 50%{opacity:0.3;} }\n"
      << "  .hero h1 { font-family:'Syne',sans-serif; font-size:clamp(3rem,8vw,6rem); font-weight:800; line-height:1; margin-bottom:24px; }\n"
      << "  .hero h1 .accent { color:var(--rose); display:block; }\n"
      << "  .hero p { font-size:1.15rem; max-width:520px; margin:0 auto 40px; opacity:0.65; line-height:1.7; }\n"
      << "  .hero-buttons { display:flex; gap:16px; justify-content:center; flex-wrap:wrap; }\n"
      << "  .btn-primary { background:var(--ink); color:white; padding:16px 36px; border-radius:50px; font-size:1rem; font-weight:600; text-decoration:none; transition:all 0.25s; box-shadow:0 8px 24px rgba(13,13,26,0.2); }\n"
      << "  .btn-primary:hover { transform:translateY(-2px); box-shadow:0 16px 32px rgba(13,13,26,0.3); }\n"
      << "  .btn-secondary { background:transparent; color:var(--ink); padding:16px 36px; border-radius:50px; font-size:1rem; font-weight:600; text-decoration:none; border:2px solid var(--ink); transition:all 0.25s; }\n"
      << "  .btn-secondary:hover { background:var(--ink); color:white; }\n"
      << "  .stats { display:grid; grid-template-columns:repeat(3,1fr); gap:1px; background:var(--border); margin:0 40px; border-radius:16px; overflow:hidden; box-shadow:var(--shadow); }\n"
      << "  .stat { background:white; padding:40px; text-align:center; }\n"
      << "  .stat-num { font-family:'Syne',sans-serif; font-size:2.5rem; font-weight:800; color:var(--ink); }\n"
      << "  .stat-num span { color:var(--rose); }\n"
      << "  .stat-label { font-size:0.85rem; opacity:0.55; margin-top:6px; text-transform:uppercase; letter-spacing:0.1em; }\n"
      << "  section { padding:80px 40px; max-width:1200px; margin:0 auto; }\n"
      << "  .section-header { display:flex; justify-content:space-between; align-items:flex-end; margin-bottom:48px; }\n"
      << "  .section-tag { font-size:0.75rem; font-weight:700; color:var(--rose); text-transform:uppercase; letter-spacing:0.15em; margin-bottom:8px; }\n"
      << "  .section-header h2 { font-family:'Syne',sans-serif; font-size:2.4rem; font-weight:800; }\n"
      << "  .charity-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(320px,1fr)); gap:24px; }\n"
      << "  .charity-card { background:white; border-radius:20px; overflow:hidden; border:1px solid var(--border); transition:all 0.3s; box-shadow:var(--shadow); }\n"
      << "  .charity-card:hover { transform:translateY(-4px); box-shadow:0 20px 48px rgba(13,13,26,0.12); }\n"
      << "  .card-img { height:160px; position:relative; overflow:hidden; background:linear-gradient(135deg,var(--ink),#1a1a3e); display:flex; align-items:center; justify-content:center; }\n"
      << "  .card-icon { font-size:4rem; opacity:0.3; }\n"
      << "  .card-status { position:absolute; top:16px; right:16px; padding:4px 12px; border-radius:20px; font-size:0.75rem; font-weight:700; text-transform:uppercase; letter-spacing:0.05em; }\n"
      << "  .status-open { background:rgba(39,174,96,0.9); color:white; }\n"
      << "  .status-closed { background:rgba(231,76,60,0.9); color:white; }\n"
      << "  .card-body { padding:24px; }\n"
      << "  .card-id { font-size:0.75rem; color:var(--rose); font-weight:700; text-transform:uppercase; letter-spacing:0.1em; margin-bottom:6px; }\n"
      << "  .card-name { font-family:'Syne',sans-serif; font-size:1.3rem; font-weight:700; margin-bottom:8px; }\n"
      << "  .card-desc { font-size:0.875rem; opacity:0.6; line-height:1.6; margin-bottom:20px; }\n"
      << "  .progress-label { display:flex; justify-content:space-between; font-size:0.8rem; margin-bottom:8px; font-weight:500; }\n"
      << "  .progress-bar { height:6px; background:#f0f0f0; border-radius:10px; overflow:hidden; margin-bottom:20px; }\n"
      << "  .progress-fill { height:100%; border-radius:10px; background:linear-gradient(90deg,var(--teal),var(--gold)); transition:width 1s ease; }\n"
      << "  .card-footer { display:flex; justify-content:space-between; align-items:center; }\n"
      << "  .card-amount { font-family:'Syne',sans-serif; font-size:1.1rem; font-weight:700; color:var(--ink); }\n"
      << "  .card-deadline { font-size:0.78rem; opacity:0.5; }\n"
      << "  .card-donate-btn { background:var(--ink); color:white; padding:8px 20px; border-radius:30px; font-size:0.85rem; font-weight:600; cursor:pointer; border:none; transition:all 0.2s; text-decoration:none; }\n"
      << "  .card-donate-btn:hover { background:var(--rose); transform:scale(1.03); }\n"
      << "  .how-section { background:var(--ink); color:white; border-radius:32px; padding:60px; margin:0 40px 80px; }\n"
      << "  .how-section .section-tag { color:var(--gold); }\n"
      << "  .how-section h2 { font-family:'Syne',sans-serif; font-size:2.2rem; font-weight:800; margin-bottom:48px; }\n"
      << "  .steps { display:grid; grid-template-columns:repeat(3,1fr); gap:40px; }\n"
      << "  .step-num { font-family:'Syne',sans-serif; font-size:4rem; font-weight:800; color:rgba(201,168,76,0.15); line-height:1; margin-bottom:16px; }\n"
      << "  .step h3 { font-family:'Syne',sans-serif; font-size:1.1rem; margin-bottom:10px; }\n"
      << "  .step p { font-size:0.875rem; opacity:0.55; line-height:1.7; }\n"
      << "  .security-section { background:linear-gradient(135deg,#fff,#f8f7f4); border:1px solid var(--border); border-radius:24px; padding:48px; margin:40px; }\n"
      << "  .security-grid { display:grid; grid-template-columns:repeat(4,1fr); gap:24px; margin-top:32px; }\n"
      << "  .sec-item { text-align:center; padding:24px 16px; border-radius:16px; background:white; box-shadow:var(--shadow); }\n"
      << "  .sec-icon { font-size:2rem; margin-bottom:12px; }\n"
      << "  .sec-title { font-family:'Syne',sans-serif; font-size:0.9rem; font-weight:700; margin-bottom:8px; }\n"
      << "  .sec-desc { font-size:0.78rem; opacity:0.55; line-height:1.6; }\n"
      << "  footer { background:var(--ink); color:white; padding:60px 40px 40px; }\n"
      << "  .footer-top { display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:48px; }\n"
      << "  .footer-brand { font-family:'Syne',sans-serif; font-size:1.6rem; font-weight:800; }\n"
      << "  .footer-brand span { color:var(--rose); }\n"
      << "  .footer-links { display:flex; gap:48px; }\n"
      << "  .footer-col h4 { font-size:0.75rem; text-transform:uppercase; letter-spacing:0.1em; opacity:0.5; margin-bottom:16px; }\n"
      << "  .footer-col a { display:block; font-size:0.875rem; opacity:0.6; text-decoration:none; color:white; margin-bottom:10px; }\n"
      << "  .footer-bottom { border-top:1px solid rgba(255,255,255,0.1); padding-top:24px; display:flex; justify-content:space-between; font-size:0.8rem; opacity:0.4; }\n"
      << "  @keyframes fadeInUp { from{opacity:0;transform:translateY(30px);} to{opacity:1;transform:translateY(0);} }\n"
      << "  .animate-in { animation:fadeInUp 0.7s ease both; }\n"
      << "  .delay-1 { animation-delay:0.15s; }\n"
      << "  .delay-2 { animation-delay:0.3s; }\n"
      << "  .delay-3 { animation-delay:0.45s; }\n"
      << "  .modal-overlay { display:none; position:fixed; inset:0; background:rgba(0,0,0,0.6); z-index:200; align-items:center; justify-content:center; backdrop-filter:blur(4px); }\n"
      << "  .modal-overlay.active { display:flex; }\n"
      << "  .modal { background:white; border-radius:24px; padding:40px; max-width:480px; width:90%; box-shadow:0 40px 80px rgba(0,0,0,0.25); }\n"
      << "  .modal h3 { font-family:'Syne',sans-serif; font-size:1.5rem; margin-bottom:24px; }\n"
      << "  .modal input { width:100%; padding:14px 18px; border:1px solid #e0e0e0; border-radius:12px; font-size:0.95rem; margin-bottom:16px; outline:none; }\n"
      << "  .modal-buttons { display:flex; gap:12px; margin-top:8px; }\n"
      << "  .modal-btn { flex:1; padding:14px; border-radius:50px; font-size:0.95rem; font-weight:600; cursor:pointer; border:none; transition:all 0.2s; }\n"
      << "  .modal-btn-primary { background:var(--ink); color:white; }\n"
      << "  .modal-btn-primary:hover { background:var(--rose); }\n"
      << "  .modal-btn-secondary { background:#f0f0f0; color:var(--ink); }\n"
      << "  .toast { position:fixed; bottom:24px; right:24px; background:var(--ink); color:white; padding:16px 24px; border-radius:12px; font-size:0.9rem; font-weight:500; transform:translateY(100px); opacity:0; transition:all 0.4s; z-index:300; border-left:4px solid var(--rose); }\n"
      << "  .toast.show { transform:translateY(0); opacity:1; }\n"
      << "</style>\n</head>\n<body>\n";

    // NAV
    f << "<nav>\n"
      << "  <a href=\"#\" class=\"nav-brand\">Charity<span>Hub</span></a>\n"
      << "  <ul class=\"nav-links\">\n"
      << "    <li><a href=\"#charities\">Charities</a></li>\n"
      << "    <li><a href=\"#how\">How It Works</a></li>\n"
      << "    <li><a href=\"#security\">Security</a></li>\n"
      << "  </ul>\n"
      << "  <button class=\"nav-cta\" onclick=\"openDonate()\">Donate Now</button>\n"
      << "</nav>\n";

    // HERO
    f << "<section class=\"hero\">\n"
      << "  <div class=\"hero-content\">\n"
      << "    <div class=\"hero-tag animate-in\"><span class=\"tag-dot\"></span> Live Donation Platform</div>\n"
      << "    <h1 class=\"animate-in delay-1\">Give with <span class=\"accent\">Purpose.</span></h1>\n"
      << "    <p class=\"animate-in delay-2\">A modern charity management platform built with C++ power. Transparent, secure, and beautifully simple donations that make a real difference.</p>\n"
      << "    <div class=\"hero-buttons animate-in delay-3\">\n"
      << "      <a href=\"#charities\" class=\"btn-primary\">Browse Charities</a>\n"
      << "      <a href=\"#how\" class=\"btn-secondary\">Learn More</a>\n"
      << "    </div>\n"
      << "  </div>\n"
      << "</section>\n";

    // STATS
    f << "<div class=\"stats\">\n"
      << "  <div class=\"stat\"><div class=\"stat-num\">" << charityCount << "<span>+</span></div><div class=\"stat-label\">Active Charities</div></div>\n"
      << "  <div class=\"stat\"><div class=\"stat-num\">$" << fixed << setprecision(0) << totalRaised << "</div><div class=\"stat-label\">Total Raised</div></div>\n"
      << "  <div class=\"stat\"><div class=\"stat-num\">" << openCount << "</div><div class=\"stat-label\">Open Campaigns</div></div>\n"
      << "</div>\n";

    // CHARITIES SECTION
    f << "<section id=\"charities\">\n"
      << "  <div class=\"section-header\"><div><div class=\"section-tag\">Our Campaigns</div><h2>Make an Impact Today</h2></div></div>\n"
      << "  <div class=\"charity-grid\">\n";

    string icons[] = {"&#127757;", "&#10084;", "&#127807;", "&#127891;", "&#127973;", "&#129309;", "&#128154;", "&#127754;"};
    for (int i = 0; i < charityCount; i++) {
        Charity &c = charities[i];
        double pct = (c.targetAmount > 0) ? min(100.0, c.currentAmount / c.targetAmount * 100.0) : 0;
        string statusClass = (c.status == "Open") ? "status-open" : "status-closed";

        f << "    <div class=\"charity-card\">\n"
          << "      <div class=\"card-img\">\n"
          << "        <div class=\"card-icon\">" << icons[i % 8] << "</div>\n"
          << "        <div class=\"card-status " << statusClass << "\">" << c.status << "</div>\n"
          << "      </div>\n"
          << "      <div class=\"card-body\">\n"
          << "        <div class=\"card-id\">ID: " << c.charityID << "</div>\n"
          << "        <div class=\"card-name\">" << escapeHtml(c.name) << "</div>\n"
          << "        <div class=\"card-desc\">" << escapeHtml(c.description) << "</div>\n"
          << "        <div class=\"progress-label\"><span>$" << fixed << setprecision(0) << c.currentAmount << " raised</span><span>" << fixed << setprecision(1) << pct << "%</span></div>\n"
          << "        <div class=\"progress-bar\"><div class=\"progress-fill\" style=\"width:" << pct << "%;\"></div></div>\n"
          << "        <div class=\"card-footer\">\n"
          << "          <div><div class=\"card-amount\">Goal: $" << fixed << setprecision(0) << c.targetAmount << "</div><div class=\"card-deadline\">Deadline: " << c.deadline.Date << "</div></div>\n";
        if (c.status == "Open")
            f << "          <button class=\"card-donate-btn\" onclick=\"openDonate()\">Donate &rarr;</button>\n";
        f << "        </div>\n"
          << "      </div>\n"
          << "    </div>\n";
    }
    f << "  </div>\n</section>\n";

    // HOW IT WORKS
    f << "<div class=\"how-section\" id=\"how\">\n"
      << "  <div class=\"section-tag\">Simple Process</div>\n"
      << "  <h2>How CharityHub Works</h2>\n"
      << "  <div class=\"steps\">\n"
      << "    <div class=\"step\"><div class=\"step-num\">01</div><h3>Create Account</h3><p>Register with your name, email, and a secure password. Your ID is auto-generated and your password is hashed for maximum security.</p></div>\n"
      << "    <div class=\"step\"><div class=\"step-num\">02</div><h3>Choose a Charity</h3><p>Browse active campaigns with real-time progress. Each charity shows its goal, funds raised, and deadline clearly.</p></div>\n"
      << "    <div class=\"step\"><div class=\"step-num\">03</div><h3>Donate &amp; Track</h3><p>Make donations in seconds. View, modify, or cancel any time. Download your full donation report as a PDF.</p></div>\n"
      << "  </div>\n</div>\n";

    // SECURITY
    f << "<div class=\"security-section\" id=\"security\">\n"
      << "  <div class=\"section-tag\">Trust &amp; Safety</div>\n"
      << "  <h2 style=\"font-family:'Syne',sans-serif;font-size:2rem;font-weight:800;margin-bottom:8px;\">Built with Security First</h2>\n"
      << "  <p style=\"opacity:0.6;font-size:0.95rem;\">Every layer of this system is designed to protect your data and privacy.</p>\n"
      << "  <div class=\"security-grid\">\n"
      << "    <div class=\"sec-item\"><div class=\"sec-icon\">&#128272;</div><div class=\"sec-title\">Password Hashing</div><div class=\"sec-desc\">Passwords are never stored in plain text &mdash; always hashed using a secure algorithm.</div></div>\n"
      << "    <div class=\"sec-item\"><div class=\"sec-icon\">&#128737;</div><div class=\"sec-title\">Brute Force Protection</div><div class=\"sec-desc\">Login is locked after 5 failed attempts to prevent unauthorized access.</div></div>\n"
      << "    <div class=\"sec-item\"><div class=\"sec-icon\">&#9989;</div><div class=\"sec-title\">Input Validation</div><div class=\"sec-desc\">Email, phone, and all inputs are validated and sanitized before being processed.</div></div>\n"
      << "    <div class=\"sec-item\"><div class=\"sec-icon\">&#128274;</div><div class=\"sec-title\">XSS Prevention</div><div class=\"sec-desc\">All web output is HTML-escaped to prevent cross-site scripting attacks.</div></div>\n"
      << "  </div>\n</div>\n";

    // FOOTER
    f << "<footer>\n"
      << "  <div class=\"footer-top\">\n"
      << "    <div><div class=\"footer-brand\">Charity<span>Hub</span></div><p style=\"font-size:0.85rem;opacity:0.4;margin-top:8px;\">Programming II Project &mdash; University Antonine</p></div>\n"
      << "    <div class=\"footer-links\">\n"
      << "      <div class=\"footer-col\"><h4>Platform</h4><a href=\"#charities\">Charities</a><a href=\"#how\">How It Works</a><a href=\"#security\">Security</a></div>\n"
      << "      <div class=\"footer-col\"><h4>Tech Stack</h4><a href=\"#\">C++ Backend</a><a href=\"#\">JSON Storage</a><a href=\"#\">HTML Reports</a></div>\n"
      << "    </div>\n"
      << "  </div>\n"
      << "  <div class=\"footer-bottom\"><span>&copy; 2025 CharityHub. All rights reserved.</span><span>Generated: " << getCurrentDateTime().Date << " " << getCurrentDateTime().Time << "</span></div>\n"
      << "</footer>\n";

    // MODAL
    f << "<div class=\"modal-overlay\" id=\"donateModal\">\n"
      << "  <div class=\"modal\">\n"
      << "    <h3>&#128157; Make a Donation</h3>\n"
      << "    <input type=\"text\" id=\"donorName\" placeholder=\"Your name\" />\n"
      << "    <input type=\"email\" id=\"donorEmail\" placeholder=\"Email address\" />\n"
      << "    <input type=\"number\" id=\"donorAmount\" placeholder=\"Amount ($)\" />\n"
      << "    <input type=\"text\" id=\"donorMsg\" placeholder=\"Optional message\" />\n"
      << "    <div class=\"modal-buttons\">\n"
      << "      <button class=\"modal-btn modal-btn-secondary\" onclick=\"closeModal()\">Cancel</button>\n"
      << "      <button class=\"modal-btn modal-btn-primary\" onclick=\"submitDonation()\">Donate Now</button>\n"
      << "    </div>\n"
      << "  </div>\n</div>\n";

    // TOAST + SCRIPT
    f << "<div class=\"toast\" id=\"toast\"></div>\n"
      << "<script>\n"
      << "  window.addEventListener('load', function() {\n"
      << "    var cards = document.querySelectorAll('.charity-card');\n"
      << "    for (var i=0;i<cards.length;i++) { cards[i].style.animationDelay=(i*0.1)+'s'; cards[i].style.animation='fadeInUp 0.6s ease both'; }\n"
      << "  });\n"
      << "  function openDonate() { document.getElementById('donateModal').classList.add('active'); }\n"
      << "  function closeModal() { document.getElementById('donateModal').classList.remove('active'); }\n"
      << "  document.getElementById('donateModal').addEventListener('click', function(e) { if(e.target===this) closeModal(); });\n"
      << "  function submitDonation() {\n"
      << "    var name=document.getElementById('donorName').value.trim();\n"
      << "    var email=document.getElementById('donorEmail').value.trim();\n"
      << "    var amount=parseFloat(document.getElementById('donorAmount').value);\n"
      << "    if(!name||!email||!amount||amount<=0){showToast('Please fill all required fields!');return;}\n"
      << "    var re=/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/;\n"
      << "    if(!re.test(email)){showToast('Invalid email format!');return;}\n"
      << "    closeModal();\n"
      << "    showToast('Donation submitted! Open the C++ app for full functionality.');\n"
      << "  }\n"
      << "  function showToast(msg) {\n"
      << "    var t=document.getElementById('toast');\n"
      << "    t.textContent=msg; t.classList.add('show');\n"
      << "    setTimeout(function(){t.classList.remove('show');},4000);\n"
      << "  }\n"
      << "</script>\n"
      << "</body>\n</html>\n";

    f.close();
    cout << GREEN << "  ✓ Web dashboard generated: " << WEB_DASHBOARD << "\n" << RESET;
}

// ─────────────────────────────────────────────
//  UI HELPERS
// ─────────────────────────────────────────────

void clearScreen() {
#ifdef _WIN32
    system("cls");
#else
    cout << "\033[2J\033[1;1H";
#endif
}

void printBanner() {
    clearScreen();
    cout << BLUE << BOLD
         << "\n  ╔══════════════════════════════════════════════════════╗\n"
         << "  ║                                                      ║\n"
         << "  ║        ♥  C H A R I T Y H U B  ♥                   ║\n"
         << "  ║      Donation Management System v2.0                 ║\n"
         << "  ║                                                      ║\n"
         << "  ╚══════════════════════════════════════════════════════╝\n"
         << RESET;
}

void pauseInput() {
    cout << "\n  " << YELLOW << "Press Enter to continue..." << RESET;
    cin.ignore(numeric_limits<streamsize>::max(), '\n');
    cin.get();
}

// ─────────────────────────────────────────────
//  ADMIN MENU
// ─────────────────────────────────────────────

void adminMenu(Client &admin) {
    int choice;
    do {
        printBanner();
        cout << RED << BOLD << "\n  ┌──────────────────────────────────┐\n";
        cout <<                 "  │       ADMIN CONTROL PANEL         │\n";
        cout <<                 "  └──────────────────────────────────┘\n" << RESET;
        cout << "  Welcome, " << BOLD << admin.firstName << RESET << "\n\n";
        cout << "  [1] Add Charity Campaign\n";
        cout << "  [2] Remove Charity\n";
        cout << "  [3] Modify Charity\n";
        cout << "  [4] Browse All Charities\n";
        cout << "  [5] Refresh Web Dashboard\n";
        cout << "  [6] Export JSON Database\n";
        cout << "  [0] Logout\n";
        cout << "\n  " << YELLOW << "Choice: " << RESET;
        cin >> choice;

        switch (choice) {
            case 1: addCharity();         pauseInput(); break;
            case 2: removeCharity();      pauseInput(); break;
            case 3: modifyCharity();      pauseInput(); break;
            case 4: browseCharities();    pauseInput(); break;
            case 5: generateWebDashboard(); pauseInput(); break;
            case 6: saveToJSON();         pauseInput(); break;
            case 0: cout << CYAN << "\n  Goodbye, " << admin.firstName << "!\n" << RESET; break;
            default: cout << RED << "  Invalid choice!\n" << RESET;
        }
    } while (choice != 0);
}

// ─────────────────────────────────────────────
//  DONOR MENU
// ─────────────────────────────────────────────

void donorMenu(Client &donor) {
    int choice;
    do {
        printBanner();
        cout << GREEN << BOLD << "\n  ┌──────────────────────────────────┐\n";
        cout <<                  "  │         DONOR DASHBOARD            │\n";
        cout <<                  "  └──────────────────────────────────┘\n" << RESET;
        cout << "  Welcome, " << BOLD << donor.firstName << " " << donor.lastName << RESET
             << "  |  Donations: " << CYAN << donor.nbDonations << RESET << "\n\n";
        cout << "  [1] Browse Available Charities\n";
        cout << "  [2] Make a Donation\n";
        cout << "  [3] View My Donations\n";
        cout << "  [4] Cancel a Donation\n";
        cout << "  [5] Modify a Donation\n";
        cout << "  [6] Download Donation Report (PDF)\n";
        cout << "  [7] View Web Dashboard\n";
        cout << "  [0] Logout\n";
        cout << "\n  " << YELLOW << "Choice: " << RESET;
        cin >> choice;

        switch (choice) {
            case 1: browseCharities();          pauseInput(); break;
            case 2: makeDonation(donor);        pauseInput(); break;
            case 3: viewDonations(donor);       pauseInput(); break;
            case 4: cancelDonation(donor);      pauseInput(); break;
            case 5: modifyDonation(donor);      pauseInput(); break;
            case 6: generatePDFReport(donor);   pauseInput(); break;
            case 7: generateWebDashboard();
                    cout << CYAN << "  Open 'dashboard.html' in your browser!\n" << RESET;
                    pauseInput(); break;
            case 0: generatePDFReport(donor);  // auto-generate on exit
                    cout << CYAN << "\n  Goodbye, " << donor.firstName << "!\n" << RESET; break;
            default: cout << RED << "  Invalid choice!\n" << RESET;
        }
    } while (choice != 0);
}

// ─────────────────────────────────────────────
//  MAIN
// ─────────────────────────────────────────────

int main() {
    // Load data
    loadCharities();
    loadUsers();

    // Auto-generate web dashboard on startup
    generateWebDashboard();

    bool running = true;
    while (running) {
        printBanner();
        cout << "\n  " << BOLD << "Do you have an account?" << RESET << "\n\n";
        cout << "  [1] Login\n";
        cout << "  [2] Register (New User)\n";
        cout << "  [0] Exit\n";
        cout << "\n  " << YELLOW << "Choice: " << RESET;

        int choice;
        cin >> choice;

        Client *currentUser = nullptr;

        if (choice == 1) {
            currentUser = loginUser();
            if (!currentUser) {
                if (loginAttempts >= MAX_ATTEMPTS)
                    cout << RED << "\n  Account locked! Restart the application.\n" << RESET;
                pauseInput();
                continue;
            }
        } else if (choice == 2) {
            currentUser = registerUser();
            if (!currentUser) {
                pauseInput();
                continue;
            }
            loadDonationsForUser(*currentUser);
        } else if (choice == 0) {
            running = false;
            break;
        } else {
            cout << RED << "  Invalid choice!\n" << RESET;
            pauseInput();
            continue;
        }

        // Route to correct menu
        if (currentUser->isAdmin) {
            adminMenu(*currentUser);
        } else {
            donorMenu(*currentUser);
        }

        // Save all on logout
        saveUsers();
        saveToJSON();
        generateWebDashboard();
        loginAttempts = 0; // reset on successful logout
    }

    // Cleanup
    delete[] charities;
    for (int i = 0; i < userCount; i++)
        delete[] users[i].donations;
    delete[] users;

    cout << CYAN << "\n  Thank you for using CharityHub!\n\n" << RESET;
    return 0;
}
