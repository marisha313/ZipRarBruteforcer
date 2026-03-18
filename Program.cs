using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text; //работа с текстом и кодировками
using System.Text.RegularExpressions;
using System.Threading; // многопоточность (чтобы программа не зависала)
using System.Threading.Tasks;
using System.Windows.Forms;
using System.Security.Cryptography; // криптография 
using SharpCompress.Archives;
using SharpCompress.Archives.Rar;
using SharpCompress.Archives.Zip;
using SharpCompress.Readers;

namespace ZipRarBruteforcer
{
    // === ДЕЛЕГАТЫ ===
    public delegate void ProgressHandler(int percent, string currentPassword, double speed, long tested);
    public delegate void PasswordFoundHandler(string password);
    public delegate void ErrorHandler(string message);
    public delegate void StatusChangedHandler(string status);

    // === ИНТЕРФЕЙС СТРАТЕГИИ ===
    public interface IPasswordProvider : IEnumerable<string>
    {
        void Reset();
        string StrategyName { get; } // название стратегии (для отображения
        long TotalCount { get; } // количество паролейу
    }

    // === СТРАТЕГИЯ 1: СЛОВАРЬ ИЗ ФАЙЛА ===
    public class DictionaryProvider : IPasswordProvider
    {
        private readonly List<string> _passwords;
        private readonly string _filePath;

        public string StrategyName
        {
            get { return $"Словарь: {Path.GetFileName(_filePath)}"; }
        }

        public long TotalCount
        {
            get { return _passwords.Count; }
        }

        public DictionaryProvider(string filePath)
        {
            _filePath = filePath;

            if (!File.Exists(filePath))
                throw new FileNotFoundException($"Файл словаря не найден: {filePath}");

            _passwords = new List<string>();
            using (StreamReader reader = new StreamReader(filePath))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (!string.IsNullOrWhiteSpace(line))
                        _passwords.Add(line.Trim());
                }
            }
        }

        public IEnumerator<string> GetEnumerator()
        {
            foreach (string password in _passwords)
                yield return password;
        }

        IEnumerator IEnumerable.GetEnumerator() { return GetEnumerator(); }
        public void Reset() { }
    }

    // === СТРАТЕГИЯ 2: МАСКА (РЕГУЛЯРКИ) ===
    public class MaskProvider : IPasswordProvider
    {
        private readonly string _mask;
        private readonly List<char[]> _charSets;
        private readonly long _totalCount;

        public string StrategyName
        {
            get { return $"Маска: {_mask}"; }
        }

        public long TotalCount
        {
            get { return _totalCount; }
        }

        public MaskProvider(string mask)
        {
            _mask = mask;
            _charSets = ParseMask(mask);
            _totalCount = CalculateTotalCount();
        }

        private List<char[]> ParseMask(string mask)
        {
            var charSets = new List<char[]>();
            var regex = new Regex(@"\?([luds])");
            var matches = regex.Matches(mask);

            foreach (Match match in matches)
            {
                char type = match.Groups[1].Value[0];

                switch (type)
                {
                    case 'l':
                        charSets.Add("abcdefghijklmnopqrstuvwxyz".ToCharArray());
                        break;
                    case 'u':
                        charSets.Add("ABCDEFGHIJKLMNOPQRSTUVWXYZ".ToCharArray());
                        break;
                    case 'd':
                        charSets.Add("0123456789".ToCharArray());
                        break;
                    case 's':
                        charSets.Add("!@#$%^&*()_+-=[]{};':\",./<>?".ToCharArray());
                        break;
                }
            }
            return charSets;
        }

        private long CalculateTotalCount()
        {
            long total = 1;
            foreach (var set in _charSets)
                total *= set.Length;
            return total;
        }

        public IEnumerator<string> GetEnumerator()
        {
            if (_charSets.Count == 0) yield break;
            int[] indices = new int[_charSets.Count];

            while (true)
            {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < _charSets.Count; i++)
                    sb.Append(_charSets[i][indices[i]]);

                yield return sb.ToString();

                int pos = indices.Length - 1;
                while (pos >= 0)
                {
                    indices[pos]++;
                    if (indices[pos] < _charSets[pos].Length)
                        break;
                    indices[pos] = 0;
                    pos--;
                }
                if (pos < 0) break;
            }
        }

        IEnumerator IEnumerable.GetEnumerator() { return GetEnumerator(); }
        public void Reset() { }
    }

    // === ПРОВЕРКА АРХИВА (УНИВЕРСАЛЬНАЯ ВЕРСИЯ) ===
    public unsafe class ArchiveChecker : IDisposable
    {
        private readonly string _archivePath;
        private readonly ArchiveType _archiveType;
        private static readonly uint[] Crc32Table;

        public enum ArchiveType { Zip, Rar }

        static ArchiveChecker()
        {
            Crc32Table = new uint[256];
            for (uint i = 0; i < 256; i++)
            {
                uint crc = i;
                for (int j = 0; j < 8; j++)
                {
                    if ((crc & 1) == 1)
                        crc = (crc >> 1) ^ 0xEDB88320;
                    else
                        crc >>= 1;
                }
                Crc32Table[i] = crc;
            }
        }

        public ArchiveChecker(string archivePath, ArchiveType type)
        {
            _archivePath = archivePath;
            _archiveType = type;

            if (!File.Exists(archivePath))
                throw new FileNotFoundException("Архив не найден");
        }

        // Демонстрация unsafe кода
        private unsafe uint ComputeFastHash(string password)
        {
            byte[] pwdBytes = Encoding.UTF8.GetBytes(password);

            fixed (byte* pwdPtr = pwdBytes)
            {
                byte** doublePtr = &pwdPtr;

                uint crc = 0xFFFFFFFF;
                for (int i = 0; i < pwdBytes.Length; i++)
                {
                    crc = (crc >> 8) ^ Crc32Table[(crc ^ (*doublePtr)[i]) & 0xFF];
                }

                return crc ^ 0xFFFFFFFF;
            }
        }

        // Универсальная проверка для любого архива
        private bool CheckAnyArchivePassword(string password)
        {
            try
            {
                // Используем ArchiveFactory для открытия любого архива
                var options = new ReaderOptions();

                // Устанавливаем пароль через свойства
                var passwordProperty = options.GetType().GetProperty("Password");
                if (passwordProperty != null)
                    passwordProperty.SetValue(options, password);

                using (var archive = ArchiveFactory.OpenArchive(_archivePath, options))
                {
                    // Пробуем прочитать первый файл
                    foreach (var entry in archive.Entries)
                    {
                        if (entry.IsDirectory) continue;

                        try
                        {
                            using (MemoryStream ms = new MemoryStream())
                            {
                                entry.WriteTo(ms);
                                return true;
                            }
                        }
                        catch (Exception)
                        {
                            return false;
                        }
                    }
                    return true;
                }
            }
            catch (Exception ex)
            {
                // Логируем ошибку
                System.Diagnostics.Debug.WriteLine($"Ошибка проверки: {ex.Message}");
                return false;
            }
        }

        public bool CheckPassword(string password, ref long attemptCounter)
        {
            attemptCounter++;

            // Демонстрация unsafe кода
            uint hash = ComputeFastHash(password);

            // Проверка архива
            return CheckAnyArchivePassword(password);
        }

        public void Dispose() { }
    }

    // === ДВИЖОК ВЗЛОМА ===
    public class CrackerEngine
    {
        public event ProgressHandler Progress;
        public event PasswordFoundHandler PasswordFound;
        public event StatusChangedHandler StatusChanged;

        private readonly string _archivePath;
        private readonly ArchiveChecker.ArchiveType _archiveType;
        private CancellationTokenSource _cts;
        private Task _workTask;

        public bool IsRunning { get; private set; }

        public CrackerEngine(string archivePath, ArchiveChecker.ArchiveType type)
        {
            _archivePath = archivePath;
            _archiveType = type;
        }

        public void Start(IPasswordProvider provider)
        {
            if (IsRunning) return;

            IsRunning = true;
            _cts = new CancellationTokenSource();
            var token = _cts.Token;

            if (StatusChanged != null)
                StatusChanged("Запуск...");

            _workTask = Task.Run(() =>
            {
                long tested = 0;
                DateTime startTime = DateTime.Now;

                provider.Reset();

                using (var checker = new ArchiveChecker(_archivePath, _archiveType))
                {
                    foreach (string password in provider)
                    {
                        if (token.IsCancellationRequested)
                        {
                            if (StatusChanged != null)
                                StatusChanged("Остановлено");
                            break;
                        }

                        try
                        {
                            if (checker.CheckPassword(password, ref tested))
                            {
                                if (PasswordFound != null)
                                    PasswordFound(password);
                                if (StatusChanged != null)
                                    StatusChanged($"Пароль найден: {password}");
                                break;
                            }
                        }
                        catch (Exception ex)
                        {
                            System.Diagnostics.Debug.WriteLine($"Ошибка: {ex.Message}");
                        }

                        // Обновление прогресса каждые 100 попыток (не нагружает UI)
                        if (tested % 100 == 0)
                        {
                            double speed = tested / (DateTime.Now - startTime).TotalSeconds;
                            int percent = provider.TotalCount > 0
                                ? (int)((double)tested / provider.TotalCount * 100)
                                : 0;

                            if (Progress != null)
                                Progress(percent, password, speed, tested);
                        }
                    }
                }

                if (StatusChanged != null)
                    StatusChanged("Завершено");
                IsRunning = false;
            }, token);
        }

        public void Stop()
        {
            if (_cts != null)
                _cts.Cancel();
            if (StatusChanged != null)
                StatusChanged("Остановка...");
        }

        public async Task WaitAsync()
        {
            if (_workTask != null)
                await _workTask;
        }
    }

    // === ГЛАВНАЯ ФОРМА ===
    public class MainForm : Form
    {
        private CrackerEngine _engine;
        private IPasswordProvider _provider;

        private TextBox txtArchivePath;
        private Button btnBrowseArchive;
        private TextBox txtDictionaryPath;
        private Button btnBrowseDictionary;
        private CheckBox chkUseMask;
        private TextBox txtMask;
        private ComboBox cmbArchiveType;
        private Button btnStart;
        private Button btnStop;
        private ProgressBar progressBar1;
        private ListBox lstLog;
        private StatusStrip statusStrip1;
        private ToolStripStatusLabel toolStripStatusLabel1;
        private ToolStripStatusLabel toolStripStatusLabel2;
        private ToolStripStatusLabel toolStripStatusLabel3;
        private ToolStripStatusLabel toolStripStatusLabel4;
        private GroupBox grpArchive;
        private GroupBox grpDictionary;
        private Label lblDictStats;
        private ToolTip toolTip1;
        private Button btnCopyPassword;
        private TextBox txtFoundPassword;

        public MainForm()
        {
            // Инициализация компонентов вручную для C# 7.3
            this.Text = "ZIP/RAR Bruteforcer";
            this.ClientSize = new System.Drawing.Size(620, 550);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.FormClosing += MainForm_FormClosing;

            // Архив
            grpArchive = new GroupBox();
            grpArchive.Text = "Архив (ZIP или RAR)";
            grpArchive.Location = new System.Drawing.Point(12, 12);
            grpArchive.Size = new System.Drawing.Size(580, 90);

            txtArchivePath = new TextBox();
            txtArchivePath.Location = new System.Drawing.Point(10, 25);
            txtArchivePath.Size = new System.Drawing.Size(470, 20);

            btnBrowseArchive = new Button();
            btnBrowseArchive.Text = "Обзор...";
            btnBrowseArchive.Location = new System.Drawing.Point(490, 23);
            btnBrowseArchive.Size = new System.Drawing.Size(75, 25);
            btnBrowseArchive.Click += BtnBrowseArchive_Click;

            Label lblType = new Label();
            lblType.Text = "Тип архива:";
            lblType.Location = new System.Drawing.Point(10, 55);
            lblType.Size = new System.Drawing.Size(70, 20);

            cmbArchiveType = new ComboBox();
            cmbArchiveType.Location = new System.Drawing.Point(90, 55);
            cmbArchiveType.Size = new System.Drawing.Size(100, 21);
            cmbArchiveType.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbArchiveType.Items.Add("ZIP");
            cmbArchiveType.Items.Add("RAR");
            cmbArchiveType.SelectedIndex = 0;

            grpArchive.Controls.Add(txtArchivePath);
            grpArchive.Controls.Add(btnBrowseArchive);
            grpArchive.Controls.Add(lblType);
            grpArchive.Controls.Add(cmbArchiveType);

            // Словарь/Маска
            grpDictionary = new GroupBox();
            grpDictionary.Text = "Словарь / Маска";
            grpDictionary.Location = new System.Drawing.Point(12, 110);
            grpDictionary.Size = new System.Drawing.Size(580, 100);

            txtDictionaryPath = new TextBox();
            txtDictionaryPath.Location = new System.Drawing.Point(10, 25);
            txtDictionaryPath.Size = new System.Drawing.Size(470, 20);

            btnBrowseDictionary = new Button();
            btnBrowseDictionary.Text = "Обзор...";
            btnBrowseDictionary.Location = new System.Drawing.Point(490, 23);
            btnBrowseDictionary.Size = new System.Drawing.Size(75, 25);
            btnBrowseDictionary.Click += BtnBrowseDictionary_Click;

            chkUseMask = new CheckBox();
            chkUseMask.Text = "Использовать маску";
            chkUseMask.Location = new System.Drawing.Point(10, 55);
            chkUseMask.Size = new System.Drawing.Size(150, 20);
            chkUseMask.CheckedChanged += ChkUseMask_CheckedChanged;

            txtMask = new TextBox();
            txtMask.Location = new System.Drawing.Point(170, 55);
            txtMask.Size = new System.Drawing.Size(200, 20);
            txtMask.Enabled = false;

            lblDictStats = new Label();
            lblDictStats.Text = "Паролей: 0";
            lblDictStats.Location = new System.Drawing.Point(380, 57);
            lblDictStats.Size = new System.Drawing.Size(150, 20);

            grpDictionary.Controls.Add(txtDictionaryPath);
            grpDictionary.Controls.Add(btnBrowseDictionary);
            grpDictionary.Controls.Add(chkUseMask);
            grpDictionary.Controls.Add(txtMask);
            grpDictionary.Controls.Add(lblDictStats);

            // Панель для найденного пароля
            GroupBox grpFoundPassword = new GroupBox();
            grpFoundPassword.Text = "Найденный пароль";
            grpFoundPassword.Location = new System.Drawing.Point(12, 220);
            grpFoundPassword.Size = new System.Drawing.Size(580, 60);

            txtFoundPassword = new TextBox();
            txtFoundPassword.Location = new System.Drawing.Point(10, 25);
            txtFoundPassword.Size = new System.Drawing.Size(460, 20);
            txtFoundPassword.ReadOnly = true;
            txtFoundPassword.BackColor = System.Drawing.Color.White;

            btnCopyPassword = new Button();
            btnCopyPassword.Text = "Копировать";
            btnCopyPassword.Location = new System.Drawing.Point(480, 23);
            btnCopyPassword.Size = new System.Drawing.Size(85, 23);
            btnCopyPassword.Enabled = false;
            btnCopyPassword.Click += BtnCopyPassword_Click;

            grpFoundPassword.Controls.Add(txtFoundPassword);
            grpFoundPassword.Controls.Add(btnCopyPassword);

            // Кнопки
            btnStart = new Button();
            btnStart.Text = "Старт";
            btnStart.Location = new System.Drawing.Point(12, 290);
            btnStart.Size = new System.Drawing.Size(100, 30);
            btnStart.Click += BtnStart_Click;

            btnStop = new Button();
            btnStop.Text = "Стоп";
            btnStop.Location = new System.Drawing.Point(122, 290);
            btnStop.Size = new System.Drawing.Size(100, 30);
            btnStop.Enabled = false;
            btnStop.Click += BtnStop_Click;

            // Прогресс
            progressBar1 = new ProgressBar();
            progressBar1.Location = new System.Drawing.Point(232, 290);
            progressBar1.Size = new System.Drawing.Size(360, 30);

            // Лог
            lstLog = new ListBox();
            lstLog.Location = new System.Drawing.Point(12, 330);
            lstLog.Size = new System.Drawing.Size(580, 160);

            // Статус
            statusStrip1 = new StatusStrip();
            toolStripStatusLabel1 = new ToolStripStatusLabel("Скорость: 0 п/с");
            toolStripStatusLabel2 = new ToolStripStatusLabel("Проверено: 0");
            toolStripStatusLabel3 = new ToolStripStatusLabel("Текущий: ");
            toolStripStatusLabel4 = new ToolStripStatusLabel("Готов");
            statusStrip1.Items.Add(toolStripStatusLabel1);
            statusStrip1.Items.Add(toolStripStatusLabel2);
            statusStrip1.Items.Add(toolStripStatusLabel3);
            statusStrip1.Items.Add(toolStripStatusLabel4);

            toolTip1 = new ToolTip();

            // Добавление контролов
            this.Controls.Add(grpArchive);
            this.Controls.Add(grpDictionary);
            this.Controls.Add(grpFoundPassword);
            this.Controls.Add(btnStart);
            this.Controls.Add(btnStop);
            this.Controls.Add(progressBar1);
            this.Controls.Add(lstLog);
            this.Controls.Add(statusStrip1);

            UpdateMaskState();
            toolTip1.SetToolTip(txtMask, "?l - a-z\n?u - A-Z\n?d - 0-9\n?s - спецсимволы");
        }

        private void BtnCopyPassword_Click(object sender, EventArgs e)
        {
            if (!string.IsNullOrEmpty(txtFoundPassword.Text))
            {
                try
                {
                    Clipboard.SetText(txtFoundPassword.Text);
                    MessageBox.Show("Пароль скопирован в буфер обмена!", "Успешно",
                        MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                catch (Exception ex)
                {
                    MessageBox.Show($"Ошибка при копировании: {ex.Message}", "Ошибка",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private void UpdateMaskState()
        {
            txtMask.Enabled = chkUseMask.Checked;
            txtDictionaryPath.Enabled = !chkUseMask.Checked;
            btnBrowseDictionary.Enabled = !chkUseMask.Checked;
            lblDictStats.Enabled = !chkUseMask.Checked;
        }

        private void BtnBrowseArchive_Click(object sender, EventArgs e)
        {
            using (OpenFileDialog dlg = new OpenFileDialog())
            {
                dlg.Filter = "Все поддерживаемые архивы|*.zip;*.rar|ZIP файлы|*.zip|RAR файлы|*.rar|Все файлы|*.*";
                if (dlg.ShowDialog() == DialogResult.OK)
                {
                    txtArchivePath.Text = dlg.FileName;

                    if (dlg.FileName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                        cmbArchiveType.SelectedIndex = 0;
                    else if (dlg.FileName.EndsWith(".rar", StringComparison.OrdinalIgnoreCase))
                        cmbArchiveType.SelectedIndex = 1;
                }
            }
        }

        private void BtnBrowseDictionary_Click(object sender, EventArgs e)
        {
            using (OpenFileDialog dlg = new OpenFileDialog())
            {
                dlg.Filter = "Текстовые файлы|*.txt|Все файлы|*.*";
                if (dlg.ShowDialog() == DialogResult.OK)
                {
                    txtDictionaryPath.Text = dlg.FileName;
                    try
                    {
                        int lineCount = File.ReadAllLines(dlg.FileName).Length;
                        lblDictStats.Text = $"Паролей: {lineCount:N0}";
                    }
                    catch
                    {
                        lblDictStats.Text = "Ошибка чтения файла";
                    }
                }
            }
        }

        private void ChkUseMask_CheckedChanged(object sender, EventArgs e)
        {
            UpdateMaskState();
        }

        private async void BtnStart_Click(object sender, EventArgs e)
        {
            if (string.IsNullOrEmpty(txtArchivePath.Text) || !File.Exists(txtArchivePath.Text))
            {
                MessageBox.Show("Выберите существующий архив (ZIP или RAR)", "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                if (chkUseMask.Checked)
                {
                    if (string.IsNullOrEmpty(txtMask.Text))
                    {
                        MessageBox.Show("Введите маску", "Ошибка",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                    _provider = new MaskProvider(txtMask.Text);
                }
                else
                {
                    if (string.IsNullOrEmpty(txtDictionaryPath.Text) || !File.Exists(txtDictionaryPath.Text))
                    {
                        MessageBox.Show("Выберите файл словаря", "Ошибка",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                    _provider = new DictionaryProvider(txtDictionaryPath.Text);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Ошибка: {ex.Message}", "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            ArchiveChecker.ArchiveType archiveType = cmbArchiveType.SelectedIndex == 0
                ? ArchiveChecker.ArchiveType.Zip
                : ArchiveChecker.ArchiveType.Rar;

            _engine = new CrackerEngine(txtArchivePath.Text, archiveType);
            _engine.Progress += OnProgress;
            _engine.PasswordFound += OnPasswordFound;
            _engine.StatusChanged += OnStatusChanged;

            lstLog.Items.Clear();
            txtFoundPassword.Clear();
            btnCopyPassword.Enabled = false;
            progressBar1.Value = 0;

            _engine.Start(_provider);
            btnStart.Enabled = false;
            btnStop.Enabled = true;

            lstLog.Items.Add($"ЗАПУСК: {_provider.StrategyName}");
            lstLog.Items.Add($"Тип архива: {archiveType}");
            lstLog.Items.Add($"Всего комбинаций: {_provider.TotalCount:N0}");
            lstLog.Items.Add("========================================");

            await _engine.WaitAsync();

            btnStart.Enabled = true;
            btnStop.Enabled = false;
        }

        private void BtnStop_Click(object sender, EventArgs e)
        {
            if (_engine != null)
                _engine.Stop();
            btnStop.Enabled = false;
            lstLog.Items.Add("Остановлено пользователем");
        }

        private void MainForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            if (_engine != null)
                _engine.Stop();
        }

        private void OnProgress(int percent, string currentPassword, double speed, long tested)
        {
            if (InvokeRequired)
            {
                Invoke(new ProgressHandler(OnProgress), percent, currentPassword, speed, tested);
                return;
            }
            progressBar1.Value = Math.Min(100, percent);
            toolStripStatusLabel1.Text = $"Скорость: {speed:F0} п/с";
            toolStripStatusLabel2.Text = $"Проверено: {tested:N0}";
            toolStripStatusLabel3.Text = $"Текущий: {currentPassword}";
        }

        private void OnPasswordFound(string password)
        {
            if (InvokeRequired)
            {
                Invoke(new PasswordFoundHandler(OnPasswordFound), password);
                return;
            }

            txtFoundPassword.Text = password;
            btnCopyPassword.Enabled = true;

            lstLog.Items.Add("");
            lstLog.Items.Add("========================================");
            lstLog.Items.Add($"ПАРОЛЬ НАЙДЕН: {password}");
            lstLog.Items.Add("========================================");
        }

        private void OnStatusChanged(string status)
        {
            if (InvokeRequired)
            {
                Invoke(new StatusChangedHandler(OnStatusChanged), status);
                return;
            }
            toolStripStatusLabel4.Text = status;
        }
    }

    // === ТОЧКА ВХОДА ===
    static class Program
    {
        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }
}