# Role Based Access System (RBAC)

An academic Software Engineering project prototype that demonstrates user authentication and role-based authorization using **Java 17, JDBC, and MySQL 8.x**.

The application is a menu-driven Java console program. Users sign in with an account, and the application checks the permissions associated with their assigned roles before allowing protected operations. The project demonstrates the principle of least privilege: each user should receive only the access needed for their tasks.

## Project Information

- **Project:** Role Based Access System
- **Course:** II Year B. Tech – I Sem, CSE (AI&ML)
- **Academic Year:** 2026–27
- **Project Type:** Activity Based Learning / Software Engineering Project Prototype
- **Institution:** Vasireddy Venkatadri International Technological University (VVITU)

## Problem Statement

Applications often contain users who need different levels of access. Giving every user unrestricted access can expose administrative functions and confidential information. Managing permissions individually for many users can also become difficult.

This project addresses the problem by assigning permissions to reusable roles and assigning those roles to users. When a signed-in user requests a protected operation, the application checks whether at least one of the user's roles provides the required permission. If the permission is missing, the operation is denied and the event can be recorded in the audit log.

## Objectives

- Develop a Java console application with user authentication.
- Store user accounts and access-control information in a MySQL database.
- Separate authentication (who the user is) from authorization (what the user is allowed to do).
- Assign predefined roles to users and permissions to roles.
- Enforce permission checks before protected operations.
- Record important security and administrative events.
- Demonstrate both permitted and denied operations.

## Features

- Initial administrator setup when the users table is empty.
- Login and logout for active user accounts.
- User creation and user listing.
- Assignment of predefined roles to users.
- Display of roles and their permission mappings.
- Granting and revoking permissions on roles.
- Permission checks before protected operations.
- Default-deny access behaviour when a user does not have the required permission.
- Salted PBKDF2 password hashing.
- Prepared statements for user-supplied SQL values.
- Audit logging for important events, including login, role changes, permission changes, and denied access checks.
- Viewing of the latest 50 audit events.
- Input validation and database error handling.

## Roles and Permissions

The project uses four predefined roles:

| Permission | ADMIN | MANAGER | STAFF | VIEWER |
|---|:---:|:---:|:---:|:---:|
| `USER_READ` | Yes | Yes | Yes | Yes |
| `USER_CREATE` | Yes | No | No | No |
| `ROLE_ASSIGN` | Yes | No | No | No |
| `ROLE_READ` | Yes | Yes | No | No |
| `PERMISSION_GRANT` | Yes | No | No | No |
| `PERMISSION_REVOKE` | Yes | No | No | No |
| `AUDIT_READ` | Yes | No | No | No |

**Role summary**

- **ADMIN:** Full administrative access, including user creation, role assignment, permission management, and audit review.
- **MANAGER:** Can view registered users and inspect roles and permissions.
- **STAFF:** Can view registered users.
- **VIEWER:** Has read-only user-list access.

The permission mapping is stored in the database. A user's effective permissions are obtained through the roles assigned to that user.

## How Authorization Works

1. The user provides a username and password.
2. The application finds the account, verifies the stored password hash, and checks that the account is active.
3. The application identifies the permission required by the requested operation.
4. It checks the user's role assignments and the permissions mapped to those roles.
5. The operation is allowed when at least one assigned role provides the required permission. Otherwise, access is denied.
6. Important successful and denied events are recorded for review.

## Technology Stack

| Technology | Purpose |
|---|---|
| Java 17 or later | Application logic |
| MySQL 8.x | Relational database |
| JDBC | Java-to-MySQL connectivity |
| MySQL Connector/J 8.4.0 | JDBC driver |
| Maven 3.8 or later | Build and dependency management |
| MySQL Workbench | Database setup and inspection |
| IntelliJ IDEA, Eclipse, or VS Code | Development environment |

## Database Design

The database is named `rbac_db` and contains six core tables:

| Table | Purpose |
|---|---|
| `users` | Stores usernames, full names, password hashes, account status, and creation time. |
| `roles` | Stores predefined role names and descriptions. |
| `permissions` | Stores permission codes and descriptions. |
| `user_roles` | Maps users to their assigned roles. |
| `role_permissions` | Maps roles to their permitted operations. |
| `audit_logs` | Records security and administrative events. |

Primary keys, foreign keys, unique constraints, and mapping-table composite keys help maintain data integrity and prevent duplicate assignments.

## Requirements

Before running the project, install:

- JDK 17 or later
- MySQL 8.x Server
- Maven 3.8 or later
- MySQL Workbench or a MySQL command-line client

## Setup and Execution

### 1. Clone the repository

```bash
git clone <YOUR-GITHUB-REPOSITORY-URL>
cd <YOUR-REPOSITORY-FOLDER>
```

Replace the placeholders with your GitHub repository URL and local folder name.

### 2. Create the database

Open MySQL Workbench, then execute the SQL setup script:

```text
db/schema.sql
```

The script creates the `rbac_db` database, its six tables, and the initial roles, permissions, and role-permission mappings.

### 3. Configure the database connection

Before running the Java application, open `RBACApplication.java` and configure the JDBC URL, MySQL username, and password for your local MySQL installation.

The report's source listing uses the following connection settings as an example:

```java
static String url = "jdbc:mysql://localhost:3306/rbac_db";
static String user = "root";
static String pass = "change_me";
```

Replace the username and password placeholders with your local settings. **Do not commit real database passwords, API keys, or other secrets to GitHub.** For a public repository, prefer reading credentials from environment variables or another local configuration that is excluded from version control.

### 4. Build the project

From the project directory, run:

```bash
mvn clean compile
```

### 5. Run the application

```bash
mvn exec:java
```

On an empty database, the intended first-run setup creates the initial administrator account and associates it with the `ADMIN` role. After setup, users can sign in through the console menu.

## Testing Checklist

The project report defines test cases for the following scenarios. Run them against a local test database and record the actual observed results.

- Start the application with an empty `users` table and check the initial administrator setup.
- Create an administrator account and sign in with valid credentials.
- Attempt login with an incorrect password.
- Create a user with a unique username.
- Attempt to create a duplicate username.
- Assign a role to a user.
- Sign in as `STAFF` and verify that creating a user is denied.
- Sign in as `STAFF` and verify that listing users is allowed.
- Grant and revoke a permission, then verify the changed access.
- Open the audit log as an authorized administrator.
- Check that disabled accounts cannot sign in and that denied actions are recorded.

The report also specifies a password self-test command:

```bash
mvn exec:java -Dexec.args="--password-test"
```

Expected messages documented in the report:

```text
Password hash verification: PASS
Incorrect password rejection: PASS
```

## Security Notes

- Passwords are stored as salted PBKDF2-derived hashes rather than plain text.
- User-supplied SQL values should be passed using prepared statements.
- Protected operations require permission checks.
- Missing permissions result in access denial (default-deny behaviour).
- Use a dedicated MySQL account with access limited to the project database.
- Use fictitious accounts and test data for demonstrations.
- Do not publish real passwords or local database credentials.

## Project Scope and Limitations

This version is intended as a local academic prototype and classroom demonstration. It uses a console interface and a single MySQL database.

The first version does not include a web or mobile interface, multi-factor authentication, single sign-on, self-service password recovery, time-based permissions, centralized monitoring, or distributed/cloud deployment. It is not presented as a certified enterprise security product.

## Future Enhancements

- Add a graphical or web-based interface.
- Add password reset and multi-factor authentication.
- Add account lockout and password-expiry features.
- Add role creation and deletion with safeguards against administrator lockout.
- Add approval workflows for sensitive permission changes.
- Improve audit-log filtering, exporting, retention, and tamper evidence.
- Add automated unit and database integration tests.
- Strengthen deployment using TLS, secret management, monitoring, and controlled release practices.
- Explore Attribute-Based Access Control (ABAC) for context-aware permissions.

## Academic Context

This project was developed as an Activity Based Learning / Software Engineering project prototype for **II Year B. Tech – I Sem, CSE (AI&ML), Academic Year 2026–27**, at Vasireddy Venkatadri International Technological University (VVITU).

The project was completed as a team academic exercise under faculty supervision.

## Conclusion

The Role Based Access System demonstrates how Java, JDBC, and MySQL can be used to implement user authentication and role-based authorization. By separating users, roles, and permissions, checking access before protected operations, and maintaining audit records, the project provides a practical introduction to database-backed access control and the principle of least privilege.
