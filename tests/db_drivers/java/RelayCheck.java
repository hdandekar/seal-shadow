import java.sql.*;
import java.util.Properties;

public class RelayCheck {
    public static void main(String[] args) throws Exception {
        String url = "jdbc:postgresql://" + env("PG_HOST") + ":" + env("PG_PORT") + "/" + env("PG_DB") + "?sslmode=disable";
        Properties props = new Properties();
        props.setProperty("user", env("PG_USER"));
        props.setProperty("password", env("PG_TOKEN"));
        try (Connection c = DriverManager.getConnection(url, props)) {
            checkIdentity(c);
            try (Statement s = c.createStatement()) {
                s.setQueryTimeout(1);
                s.execute("select pg_sleep(10)");
                fail("statement timeout did not cancel the query");
            } catch (SQLException e) {
                expect("57014".equals(e.getSQLState()), "timeout gave " + e.getSQLState());
            }
            checkIdentity(c);
            System.out.println("ok: login, statement timeout");
        }
        props.setProperty("password", "shd_v1_notatoken");
        try (Connection c = DriverManager.getConnection(url, props)) {
            fail("a wrong token was accepted");
        } catch (SQLException e) {
            expect("28P01".equals(e.getSQLState()), "wrong token gave " + e.getSQLState());
            System.out.println("ok: wrong token refused");
        }
    }

    static void checkIdentity(Connection c) throws SQLException {
        try (ResultSet r = c.createStatement().executeQuery("select current_user || '@' || current_database()")) {
            r.next();
            String want = env("PG_USER") + "@" + env("PG_DB");
            expect(want.equals(r.getString(1)), "connected as " + r.getString(1));
        }
    }

    static String env(String name) { return System.getenv(name); }
    static void expect(boolean ok, String message) { if (!ok) fail(message); }
    static void fail(String message) { System.err.println("FAIL: " + message); System.exit(1); }
}
