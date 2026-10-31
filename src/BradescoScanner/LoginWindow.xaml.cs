using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media.Animation;

namespace BradescoScanner;

public partial class LoginWindow : Window
{
    // Apenas barreira visual de conveniência; senha fixa no cliente não é controle de acesso forte.
    private const string PasswordDigest = "307faca131557ba3adec033e4b8007b819a647b5fbe798c907cf6c2042343aa6";
    private int _attempts;
    private DateTime _blockedUntil = DateTime.MinValue;

    public LoginWindow() { InitializeComponent(); Password.Focus(); }

    private async void Access_Click(object sender, RoutedEventArgs e)
    {
        if (DateTime.UtcNow < _blockedUntil)
        {
            ErrorText.Text = $"Tente novamente em {(_blockedUntil - DateTime.UtcNow).Seconds + 1}s.";
            return;
        }
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(Password.Password));
        if (!CryptographicOperations.FixedTimeEquals(hash, Convert.FromHexString(PasswordDigest)))
        {
            _attempts++;
            Password.Clear();
            ErrorText.Text = "Senha inválida. Verifique o código de acesso.";
            if (_attempts >= 5)
            {
                _attempts = 0;
                _blockedUntil = DateTime.UtcNow.AddSeconds(30);
                ErrorText.Text = "Muitas tentativas: aguarde 30 segundos.";
            }
            var shake = new DoubleAnimationUsingKeyFrames { Duration = TimeSpan.FromMilliseconds(240) };
            shake.KeyFrames.Add(new LinearDoubleKeyFrame(10, KeyTime.FromPercent(0.25)));
            shake.KeyFrames.Add(new LinearDoubleKeyFrame(-10, KeyTime.FromPercent(0.50)));
            shake.KeyFrames.Add(new LinearDoubleKeyFrame(0, KeyTime.FromPercent(1)));
            var transform = new System.Windows.Media.TranslateTransform();
            Password.RenderTransform = transform;
            transform.BeginAnimation(System.Windows.Media.TranslateTransform.XProperty, shake);
            return;
        }

        AccessButton.IsEnabled = false;
        var fade = new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(180));
        BeginAnimation(OpacityProperty, fade);
        await Task.Delay(190);
        var main = new MainWindow { Opacity = 0 };
        Application.Current.MainWindow = main;
        main.Show();
        main.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(230)));
        Close();
    }

    private void Password_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) Access_Click(sender, new RoutedEventArgs());
    }
    private void Close_Click(object sender, RoutedEventArgs e) => Close();
    private void Border_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState == MouseButtonState.Pressed) DragMove();
    }
}
