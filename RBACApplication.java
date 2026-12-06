package rbac;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Base64;
import java.util.Scanner;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Role-Based Access Control (RBAC) console application.
 * Java 17 + MySQL 8 + JDBC.
 *
 * Run db/schema.sql first. Configure the database with these environment variables:
 * RBAC_DB_URL, RBAC_DB_USER, RBAC_DB_PASSWORD.
 */
public class RBACApplication {
    private static final int PASSWORD_ITERATIONS = 210_000;
    private static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 256;

    private final Connection connection;
    private final Scanner scanner;
    private Long currentUserId;
    private String currentUsername;
    private boolean running = true;

    private RBACApplication(Connection connection, Scanner scanner) {
        this.connection = connection;
        this.scanner = scanner;
    }

    public static void main(String[] args) {
        String url = envOrDefault(
                "RBAC_DB_URL",
                "jdbc:mysql://localhost:3306/rbac_db?useSSL=false&serverTimezone=UTC"
        );
        String dbUser = envOrDefault("RBAC_DB_USER", "root");
        String dbPassword = envOrDefault("RBAC_DB_PASSWORD", "");

        try (Connection connection = DriverManager.getConnection(url, dbUser, dbPassword);
             Scanner scanner = new Scanner(System.in)) {
            RBACApplication application = new RBACApplication(connection, scanner);
            application.start();
        } catch (SQLException e) {
            System.out.println("Could not connect to MySQL: " + e.getMessage());
            System.out.println("Check that MySQL is running, schema.sql has been executed, and the DB settings are correct.");
        }
    }

    private static String envOrDefault(String key, String fallback) {
        String value = System.getenv(key);
        return value == null || value.isBlank() ? fallback : value;
    }

    private void start() {
        System.out.println("========================================");
        System.out.println("       ROLE-BASED ACCESS CONTROL");
        System.out.println("========================================");

        try {
            createFirstAdministratorIfRequired();
            while (running) {
                if (currentUserId == null) {
                    showLoginMenu();
                } else {
                    showApplicationMenu();
                }
            }
        } catch (SQLException e) {
            System.out.println("Application error: " + e.getMessage());
        }
    }

    /** Creates the first ADMIN account when the users table is empty. */
    private void createFirstAdministratorIfRequired() throws SQLException {
        if (countRows("users") > 0) {
            return;
        }

        System.out.println("\nNo user accounts were found. Create the first administrator.");
        String username = readRequired("Administrator username: ");
        String fullName = readRequired("Administrator full name: ");
        char[] password = readPassword("Administrator password (minimum 8 characters): ");
        validatePassword(password);

        boolean previousAutoCommit = connection.getAutoCommit();
        connection.setAutoCommit(false);
        try {
            long userId = insertUser(username, fullName, password);
            long adminRoleId = getId("roles", "role_name", "ADMIN");
            assignRole(userId, adminRoleId, userId);
            insertAudit(userId, "INITIAL_ADMIN_CREATED", "SUCCESS", "First administrator account created");
            connection.commit();
            System.out.println("Administrator account created successfully. Please sign in.\n");
        } catch (Exception e) {
            connection.rollback();
            if (e instanceof SQLException sqlException) {
                throw sqlException;
            }
            throw new SQLException("Could not create the first administrator.", e);
        } finally {
            connection.setAutoCommit(previousAutoCommit);
        }
    }

    private void showLoginMenu() throws SQLException {
        System.out.println("\n1. Sign in");
        System.out.println("0. Exit");
        int choice = readInt("Choose: ");
        switch (choice) {
            case 1 -> login();
            case 0 -> running = false;
            default -> System.out.println("Invalid choice. Try again.");
        }
    }

    private void login() throws SQLException {
        String username = readRequired("Username: ");
        char[] password = readPassword("Password: ");

        String sql = "SELECT user_id, password_hash, status FROM users WHERE username = ?";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    insertAudit(null, "LOGIN", "DENIED", "Unknown username");
                    System.out.println("Invalid username or password.");
                    return;
                }

                long userId = rs.getLong("user_id");
                String storedHash = rs.getString("password_hash");
                String status = rs.getString("status");

                if (!"ACTIVE".equalsIgnoreCase(status) || !verifyPassword(password, storedHash)) {
                    insertAudit(userId, "LOGIN", "DENIED", "Invalid credentials or inactive account");
                    System.out.println("Invalid username or password, or the account is inactive.");
                    return;
                }

                currentUserId = userId;
                currentUsername = username;
                insertAudit(currentUserId, "LOGIN", "SUCCESS", "User signed in");
                System.out.println("\nWelcome, " + username + ".");
            }
        }
    }

    private void showApplicationMenu() throws SQLException {
        System.out.println("\n----------------------------------------");
        System.out.println("Signed in as: " + currentUsername);
        System.out.println("----------------------------------------");
        System.out.println("1. Create user");
        System.out.println("2. Assign role to user");
        System.out.println("3. View users");
        System.out.println("4. View roles and permissions");
        System.out.println("5. Grant permission to role");
        System.out.println("6. Revoke permission from role");
        System.out.println("7. View audit log");
        System.out.println("8. View my roles and permissions");
        System.out.println("0. Sign out");

        int choice = readInt("Choose: ");
        switch (choice) {
            case 1 -> createUser();
            case 2 -> assignRoleToUser();
            case 3 -> viewUsers();
            case 4 -> viewRolesAndPermissions();
            case 5 -> grantPermissionToRole();
            case 6 -> revokePermissionFromRole();
            case 7 -> viewAuditLog();
            case 8 -> viewMyAccess();
            case 0 -> logout();
            default -> System.out.println("Invalid choice. Try again.");
        }
    }

    private boolean requirePermission(String permissionCode) throws SQLException {
        if (hasPermission(currentUserId, permissionCode)) {
            return true;
        }
        insertAudit(currentUserId, "ACCESS_CHECK:" + permissionCode, "DENIED", "Required permission is missing");
        System.out.println("Access denied. Your role does not have " + permissionCode + " permission.");
        return false;
    }

    /** Checks permission through user_roles -> role_permissions -> permissions. */
    private boolean hasPermission(long userId, String permissionCode) throws SQLException {
        String sql = "SELECT 1 FROM user_roles ur "
                + "JOIN role_permissions rp ON rp.role_id = ur.role_id "
                + "JOIN permissions p ON p.permission_id = rp.permission_id "
                + "WHERE ur.user_id = ? AND p.permission_code = ? LIMIT 1";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setLong(1, userId);
            ps.setString(2, permissionCode);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    private void createUser() throws SQLException {
        if (!requirePermission("USER_CREATE")) return;

        String username = readRequired("New username: ");
        String fullName = readRequired("Full name: ");
        char[] password = readPassword("Temporary password (minimum 8 characters): ");
        try {
            validatePassword(password);
            long newUserId = insertUser(username, fullName, password);
            insertAudit(currentUserId, "USER_CREATE", "SUCCESS", "Created user " + username);
            System.out.println("User created successfully. Assign a role before the user signs in.");
        } catch (IllegalArgumentException e) {
            System.out.println(e.getMessage());
        } catch (SQLException e) {
            if (isDuplicateKey(e)) {
                System.out.println("That username already exists.");
            } else {
                throw e;
            }
        }
    }

    private long insertUser(String username, String fullName, char[] password) throws SQLException {
        String sql = "INSERT INTO users (username, full_name, password_hash, status) VALUES (?, ?, ?, 'ACTIVE')";
        try (PreparedStatement ps = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, username);
            ps.setString(2, fullName);
            ps.setString(3, hashPassword(password));
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (keys.next()) return keys.getLong(1);
            }
        }
        throw new SQLException("The database did not return the new user ID.");
    }

    private void assignRoleToUser() throws SQLException {
        if (!requirePermission("ROLE_ASSIGN")) return;
        listUsersBrief();
        long userId = readLong("Enter user ID: ");
        listRolesBrief();
        long roleId = readLong("Enter role ID: ");
        try {
            assignRole(userId, roleId, currentUserId);
            insertAudit(currentUserId, "ROLE_ASSIGN", "SUCCESS", "Assigned role " + roleId + " to user " + userId);
            System.out.println("Role assigned successfully.");
        } catch (SQLException e) {
            if (isDuplicateKey(e)) {
                System.out.println("That user already has this role.");
            } else if (isForeignKeyError(e)) {
                System.out.println("Invalid user ID or role ID.");
            } else {
                throw e;
            }
        }
    }

    private void assignRole(long userId, long roleId, Long assignedBy) throws SQLException {
        String sql = "INSERT INTO user_roles (user_id, role_id, assigned_by) VALUES (?, ?, ?)";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setLong(1, userId);
            ps.setLong(2, roleId);
            if (assignedBy == null) ps.setNull(3, java.sql.Types.BIGINT);
            else ps.setLong(3, assignedBy);
            ps.executeUpdate();
        }
    }

    private void viewUsers() throws SQLException {
        if (!requirePermission("USER_READ")) return;
        String sql = "SELECT u.user_id, u.username, u.full_name, u.status, "
                + "COALESCE(GROUP_CONCAT(r.role_name ORDER BY r.role_name SEPARATOR ', '), '-') AS role_names "
                + "FROM users u LEFT JOIN user_roles ur ON ur.user_id = u.user_id "
                + "LEFT JOIN roles r ON r.role_id = ur.role_id "
                + "GROUP BY u.user_id, u.username, u.full_name, u.status ORDER BY u.user_id";
        try (PreparedStatement ps = connection.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            System.out.println("\nID | USERNAME | FULL NAME | STATUS | ROLES");
            System.out.println("---------------------------------------------------------------");
            while (rs.next()) {
                System.out.printf("%d | %s | %s | %s | %s%n",
                        rs.getLong("user_id"), rs.getString("username"), rs.getString("full_name"),
                        rs.getString("status"), rs.getString("role_names"));
            }
        }
    }

    private void viewRolesAndPermissions() throws SQLException {
        if (!requirePermission("ROLE_READ")) return;
        String sql = "SELECT r.role_id, r.role_name, p.permission_code "
                + "FROM roles r LEFT JOIN role_permissions rp ON rp.role_id = r.role_id "
                + "LEFT JOIN permissions p ON p.permission_id = rp.permission_id "
                + "ORDER BY r.role_id, p.permission_code";
        try (PreparedStatement ps = connection.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            System.out.println("\nROLE ID | ROLE | PERMISSIONS");
            System.out.println("-----------------------------------------------");
            while (rs.next()) {
                String permission = rs.getString("permission_code");
                System.out.printf("%d | %s | %s%n", rs.getLong("role_id"),
                        rs.getString("role_name"), permission == null ? "(none)" : permission);
            }
        }
    }

    private void grantPermissionToRole() throws SQLException {
        if (!requirePermission("PERMISSION_GRANT")) return;
        listRolesBrief();
        long roleId = readLong("Enter role ID: ");
        listPermissionsBrief();
        long permissionId = readLong("Enter permission ID: ");
        String sql = "INSERT INTO role_permissions (role_id, permission_id, granted_by) VALUES (?, ?, ?)";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setLong(1, roleId);
            ps.setLong(2, permissionId);
            ps.setLong(3, currentUserId);
            ps.executeUpdate();
            insertAudit(currentUserId, "PERMISSION_GRANT", "SUCCESS",
                    "Granted permission " + permissionId + " to role " + roleId);
            System.out.println("Permission granted successfully.");
        } catch (SQLException e) {
            if (isDuplicateKey(e)) {
                System.out.println("That role already has this permission.");
            } else if (isForeignKeyError(e)) {
                System.out.println("Invalid role ID or permission ID.");
            } else {
                throw e;
            }
        }
    }

    private void revokePermissionFromRole() throws SQLException {
        if (!requirePermission("PERMISSION_REVOKE")) return;
        listRolesBrief();
        long roleId = readLong("Enter role ID: ");
        listPermissionsBrief();
        long permissionId = readLong("Enter permission ID: ");
        String sql = "DELETE FROM role_permissions WHERE role_id = ? AND permission_id = ?";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setLong(1, roleId);
            ps.setLong(2, permissionId);
            int affected = ps.executeUpdate();
            if (affected == 0) {
                System.out.println("No matching role-permission mapping was found.");
            } else {
                insertAudit(currentUserId, "PERMISSION_REVOKE", "SUCCESS",
                        "Revoked permission " + permissionId + " from role " + roleId);
                System.out.println("Permission revoked successfully.");
            }
        }
    }

    private void viewAuditLog() throws SQLException {
        if (!requirePermission("AUDIT_READ")) return;
        String sql = "SELECT a.audit_id, COALESCE(u.username, 'SYSTEM') AS actor, a.action_name, "
                + "a.result, a.details, a.event_time FROM audit_log a "
                + "LEFT JOIN users u ON u.user_id = a.actor_user_id "
                + "ORDER BY a.audit_id DESC LIMIT 50";
        try (PreparedStatement ps = connection.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            System.out.println("\nID | ACTOR | ACTION | RESULT | DETAILS | TIME");
            System.out.println("--------------------------------------------------------------------------");
            while (rs.next()) {
                System.out.printf("%d | %s | %s | %s | %s | %s%n",
                        rs.getLong("audit_id"), rs.getString("actor"), rs.getString("action_name"),
                        rs.getString("result"), rs.getString("details"), rs.getTimestamp("event_time"));
            }
        }
    }

    private void viewMyAccess() throws SQLException {
        String sql = "SELECT DISTINCT r.role_name, p.permission_code "
                + "FROM user_roles ur JOIN roles r ON r.role_id = ur.role_id "
                + "LEFT JOIN role_permissions rp ON rp.role_id = r.role_id "
                + "LEFT JOIN permissions p ON p.permission_id = rp.permission_id "
                + "WHERE ur.user_id = ? ORDER BY r.role_name, p.permission_code";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setLong(1, currentUserId);
            try (ResultSet rs = ps.executeQuery()) {
                System.out.println("\nYour roles and permissions:");
                boolean found = false;
                while (rs.next()) {
                    found = true;
                    String permission = rs.getString("permission_code");
                    System.out.printf("%s : %s%n", rs.getString("role_name"),
                            permission == null ? "(no permissions)" : permission);
                }
                if (!found) System.out.println("No roles have been assigned to your account.");
            }
        }
    }

    private void logout() throws SQLException {
        insertAudit(currentUserId, "LOGOUT", "SUCCESS", "User signed out");
        System.out.println("Signed out.");
        currentUserId = null;
        currentUsername = null;
    }

    private void listUsersBrief() throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT user_id, username, full_name FROM users ORDER BY user_id");
             ResultSet rs = ps.executeQuery()) {
            System.out.println("\nUsers:");
            while (rs.next()) {
                System.out.printf("%d - %s (%s)%n", rs.getLong("user_id"),
                        rs.getString("username"), rs.getString("full_name"));
            }
        }
    }

    private void listRolesBrief() throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT role_id, role_name FROM roles ORDER BY role_id");
             ResultSet rs = ps.executeQuery()) {
            System.out.println("\nRoles:");
            while (rs.next()) {
                System.out.printf("%d - %s%n", rs.getLong("role_id"), rs.getString("role_name"));
            }
        }
    }

    private void listPermissionsBrief() throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT permission_id, permission_code FROM permissions ORDER BY permission_id");
             ResultSet rs = ps.executeQuery()) {
            System.out.println("\nPermissions:");
            while (rs.next()) {
                System.out.printf("%d - %s%n", rs.getLong("permission_id"), rs.getString("permission_code"));
            }
        }
    }

    private long getId(String table, String column, String value) throws SQLException {
        // Table and column are internal constants, never supplied by the console user.
        String sql = "SELECT " + (table.equals("roles") ? "role_id" : "permission_id")
                + " FROM " + table + " WHERE " + column + " = ?";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, value);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) return rs.getLong(1);
            }
        }
        throw new SQLException("Required initial record not found: " + value);
    }

    private long countRows(String table) throws SQLException {
        if (!table.equals("users")) throw new IllegalArgumentException("Unsupported table");
        try (Statement st = connection.createStatement();
             ResultSet rs = st.executeQuery("SELECT COUNT(*) FROM users")) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private void insertAudit(Long actorId, String action, String result, String details) throws SQLException {
        String sql = "INSERT INTO audit_log (actor_user_id, action_name, result, details) VALUES (?, ?, ?, ?)";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            if (actorId == null) ps.setNull(1, java.sql.Types.BIGINT);
            else ps.setLong(1, actorId);
            ps.setString(2, action);
            ps.setString(3, result);
            ps.setString(4, details);
            ps.executeUpdate();
        }
    }

    private String hashPassword(char[] password) {
        byte[] salt = new byte[SALT_LENGTH];
        new SecureRandom().nextBytes(salt);
        byte[] hash = deriveKey(password, salt, PASSWORD_ITERATIONS);
        return "pbkdf2$" + PASSWORD_ITERATIONS + "$"
                + Base64.getEncoder().encodeToString(salt) + "$"
                + Base64.getEncoder().encodeToString(hash);
    }

    private boolean verifyPassword(char[] password, String storedValue) {
        try {
            String[] parts = storedValue.split("\\$");
            if (parts.length != 4 || !"pbkdf2".equals(parts[0])) return false;
            int iterations = Integer.parseInt(parts[1]);
            byte[] salt = Base64.getDecoder().decode(parts[2]);
            byte[] expectedHash = Base64.getDecoder().decode(parts[3]);
            byte[] actualHash = deriveKey(password, salt, iterations);
            return MessageDigest.isEqual(expectedHash, actualHash);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private byte[] deriveKey(char[] password, byte[] salt, int iterations) {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, HASH_LENGTH);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException("Password hashing is unavailable.", e);
        } finally {
            spec.clearPassword();
        }
    }

    private void validatePassword(char[] password) {
        if (password == null || password.length < 8) {
            throw new IllegalArgumentException("Password must contain at least 8 characters.");
        }
    }

    private String readRequired(String prompt) {
        while (true) {
            System.out.print(prompt);
            String value = scanner.nextLine().trim();
            if (!value.isEmpty()) return value;
            System.out.println("This field cannot be empty.");
        }
    }

    private char[] readPassword(String prompt) {
        if (System.console() != null) {
            char[] value = System.console().readPassword("%s", prompt);
            return value == null ? new char[0] : value;
        }
        System.out.print(prompt);
        return scanner.nextLine().toCharArray();
    }

    private int readInt(String prompt) {
        while (true) {
            System.out.print(prompt);
            String value = scanner.nextLine().trim();
            try {
                return Integer.parseInt(value);
            } catch (NumberFormatException e) {
                System.out.println("Enter a whole number.");
            }
        }
    }

    private long readLong(String prompt) {
        while (true) {
            System.out.print(prompt);
            String value = scanner.nextLine().trim();
            try {
                return Long.parseLong(value);
            } catch (NumberFormatException e) {
                System.out.println("Enter a valid numeric ID.");
            }
        }
    }

    private boolean isDuplicateKey(SQLException e) {
        return "23000".equals(e.getSQLState()) && e.getErrorCode() == 1062;
    }

    private boolean isForeignKeyError(SQLException e) {
        return "23000".equals(e.getSQLState()) && e.getErrorCode() == 1452;
    }
}
