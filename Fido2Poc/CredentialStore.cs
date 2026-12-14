using System.Security.Cryptography;
using Microsoft.Data.Sqlite;

public record StoredCredential(string Username, byte[] UserHandle, byte[] CredentialId, byte[] PublicKey, uint SignCount);

public sealed class CredentialStore(IWebHostEnvironment environment)
{
    private readonly string connectionString = new SqliteConnectionStringBuilder
    {
        DataSource = Path.Combine(environment.ContentRootPath, "fido2.db")
    }.ToString();

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(connectionString);
        connection.Open();
        return connection;
    }

    public void Initialize()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS credentials (
                username TEXT PRIMARY KEY COLLATE NOCASE,
                user_handle BLOB NOT NULL,
                credential_id BLOB NOT NULL UNIQUE,
                public_key BLOB NOT NULL,
                sign_count INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ceremonies (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                options TEXT NOT NULL,
                expires INTEGER NOT NULL
            );
            """;
        command.ExecuteNonQuery();
    }

    public StoredCredential? Find(string column, object value)
    {
        if (column is not ("username" or "credential_id"))
            throw new ArgumentOutOfRangeException(nameof(column));
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT username, user_handle, credential_id, public_key, sign_count FROM credentials WHERE {column} = $value";
        command.Parameters.AddWithValue("$value", value);
        using var reader = command.ExecuteReader();
        return reader.Read()
            ? new StoredCredential(reader.GetString(0), (byte[])reader[1], (byte[])reader[2], (byte[])reader[3], checked((uint)reader.GetInt64(4)))
            : null;
    }

    public void Add(StoredCredential credential)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO credentials VALUES ($username, $handle, $id, $key, $count)";
        command.Parameters.AddWithValue("$username", credential.Username);
        command.Parameters.AddWithValue("$handle", credential.UserHandle);
        command.Parameters.AddWithValue("$id", credential.CredentialId);
        command.Parameters.AddWithValue("$key", credential.PublicKey);
        command.Parameters.AddWithValue("$count", (long)credential.SignCount);
        command.ExecuteNonQuery();
    }

    public bool UpdateCounter(StoredCredential credential, uint newCount)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "UPDATE credentials SET sign_count = $new WHERE credential_id = $id AND sign_count = $old";
        command.Parameters.AddWithValue("$new", (long)newCount);
        command.Parameters.AddWithValue("$old", (long)credential.SignCount);
        command.Parameters.AddWithValue("$id", credential.CredentialId);
        return command.ExecuteNonQuery() == 1;
    }

    public string CreateCeremony(string kind, string options)
    {
        var id = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            DELETE FROM ceremonies WHERE expires <= $now;
            INSERT INTO ceremonies VALUES ($id, $kind, $options, $expires);
            """;
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        command.Parameters.AddWithValue("$now", now);
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$kind", kind);
        command.Parameters.AddWithValue("$options", options);
        command.Parameters.AddWithValue("$expires", now + 300);
        command.ExecuteNonQuery();
        return id;
    }

    public string? ConsumeCeremony(string id, string kind)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM ceremonies WHERE id = $id AND kind = $kind AND expires > $now RETURNING options";
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$kind", kind);
        command.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        return command.ExecuteScalar() as string;
    }
}
