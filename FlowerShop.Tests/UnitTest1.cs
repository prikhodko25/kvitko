using Xunit;

public class PasswordHelperTests
{
    [Fact]
    public void CorrectPassword_ReturnsTrue()
    {
        string password = "Test12345";
        string hash = PasswordHelper.HashPassword(password);

        Assert.True(
            PasswordHelper.VerifyPassword(password, hash));
    }

    [Fact]
    public void IncorrectPassword_ReturnsFalse()
    {
        string password = "Test12345";
        string hash = PasswordHelper.HashPassword(password);

        Assert.False(
            PasswordHelper.VerifyPassword("Wrong12345", hash));
    }
}
