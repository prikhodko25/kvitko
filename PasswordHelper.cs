using System.Security.Cryptography;

public static class PasswordHelper
{
    public static string HashPassword(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);

        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            210_000,
            HashAlgorithmName.SHA256,
            32);

        return
            $"pbkdf2-sha256$210000$" +
            $"{Convert.ToBase64String(salt)}$" +
            $"{Convert.ToBase64String(hash)}";
    }

    public static bool VerifyPassword(
        string password,
        string stored)
    {
        try
        {
            var parts = stored.Split('$');

            if (parts.Length != 4 ||
                parts[0] != "pbkdf2-sha256")
            {
                return false;
            }

            if (!int.TryParse(
                    parts[1],
                    out int iterations) ||
                iterations < 100_000 ||
                iterations > 1_000_000)
            {
                return false;
            }

            var salt =
                Convert.FromBase64String(parts[2]);

            var expected =
                Convert.FromBase64String(parts[3]);

            if (salt.Length != 16 ||
                expected.Length != 32)
            {
                return false;
            }

            var actual = Rfc2898DeriveBytes.Pbkdf2(
                password,
                salt,
                iterations,
                HashAlgorithmName.SHA256,
                expected.Length);

            return CryptographicOperations.FixedTimeEquals(
                actual,
                expected);
        }
        catch (FormatException)
        {
            return false;
        }
    }
}