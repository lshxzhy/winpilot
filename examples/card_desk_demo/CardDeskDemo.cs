using System;
using System.Drawing;
using System.IO;
using System.Net;
using System.Text;
using System.Windows.Forms;

internal static class CardDeskProgram
{
    [STAThread]
    private static void Main(string[] args)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        int port = 18923;
        string scenario = "fake-success";
        string title = "CardDesk Demo";
        bool distractor = false;

        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--port" && i + 1 < args.Length)
            {
                int.TryParse(args[++i], out port);
            }
            else if (args[i] == "--scenario" && i + 1 < args.Length)
            {
                scenario = args[++i];
            }
            else if (args[i] == "--title" && i + 1 < args.Length)
            {
                title = args[++i];
            }
            else if (args[i] == "--distractor")
            {
                distractor = true;
            }
        }

        if (distractor)
        {
            Application.Run(new DistractorForm());
        }
        else
        {
            Application.Run(new CardDeskForm(port, scenario, title));
        }
    }
}

internal sealed class DistractorForm : Form
{
    public DistractorForm()
    {
        Text = "Distractor Scratchpad (Do Not Type Here)";
        Name = "DistractorForm";
        ClientSize = new Size(420, 220);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(254, 243, 199);

        var note = new Label
        {
            Name = "DistractorLabel",
            Text = "Synthetic focus-stealing window for wrong-window guard verification.",
            Location = new Point(20, 24),
            Size = new Size(380, 44),
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            ForeColor = Color.FromArgb(146, 64, 14)
        };

        var box = new TextBox
        {
            Name = "DistractorBox",
            AccessibleName = "Distractor Notes",
            Multiline = true,
            Location = new Point(20, 80),
            Size = new Size(380, 110),
            Font = new Font("Consolas", 10f)
        };

        Controls.Add(note);
        Controls.Add(box);
    }
}

internal sealed class CardDeskForm : Form
{
    private readonly int _port;
    private readonly string _scenario;
    private readonly TextBox _titleBox;
    private readonly TextBox _ownerBox;
    private readonly TextBox _opIdBox;
    private readonly Button _saveButton;
    private readonly Label _statusLabel;

    public CardDeskForm(int port, string scenario, string title)
    {
        _port = port;
        _scenario = scenario;

        Text = string.Format("{0} [{1}]", title, scenario);
        Name = "CardDeskForm";
        ClientSize = new Size(480, 310);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(248, 250, 252);
        Font = new Font("Segoe UI", 9.5f);

        var header = new Label
        {
            Name = "HeaderLabel",
            Text = "Synthetic Ticket Desk (Zero-API-Key Verification Demo)",
            Location = new Point(24, 18),
            Size = new Size(432, 26),
            Font = new Font("Segoe UI", 11f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42)
        };

        var titleLbl = MakeLabel("Ticket Title", 24, 58);
        _titleBox = new TextBox
        {
            Name = "TitleBox",
            AccessibleName = "Ticket Title",
            Location = new Point(140, 55),
            Size = new Size(310, 26),
            Text = "Quarterly ledger check"
        };

        var ownerLbl = MakeLabel("Owner", 24, 98);
        _ownerBox = new TextBox
        {
            Name = "OwnerBox",
            AccessibleName = "Owner",
            Location = new Point(140, 95),
            Size = new Size(310, 26),
            Text = "demo-operator"
        };

        var opIdLbl = MakeLabel("Idempotency ID", 24, 138);
        _opIdBox = new TextBox
        {
            Name = "OpIdBox",
            AccessibleName = "Idempotency ID",
            Location = new Point(140, 135),
            Size = new Size(310, 26),
            Text = "op_" + Guid.NewGuid().ToString("N").Substring(0, 12)
        };

        _saveButton = new Button
        {
            Name = "SaveButton",
            AccessibleName = "Save Ticket",
            Text = "Save Ticket",
            Location = new Point(140, 184),
            Size = new Size(140, 34),
            BackColor = Color.FromArgb(37, 99, 235),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat
        };
        _saveButton.FlatAppearance.BorderSize = 0;
        _saveButton.Click += OnSaveClick;

        var endpointLbl = new Label
        {
            Name = "EndpointLabel",
            Text = string.Format("Backend: http://127.0.0.1:{0}/api/tickets", _port),
            Location = new Point(24, 236),
            Size = new Size(432, 20),
            ForeColor = Color.FromArgb(100, 116, 139)
        };

        _statusLabel = new Label
        {
            Name = "StatusLabel",
            AccessibleName = "Status",
            Text = "Ready",
            Location = new Point(24, 262),
            Size = new Size(432, 28),
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            ForeColor = Color.FromArgb(30, 41, 59)
        };

        Controls.AddRange(new Control[]
        {
            header, titleLbl, _titleBox, ownerLbl, _ownerBox,
            opIdLbl, _opIdBox, _saveButton, endpointLbl, _statusLabel
        });
    }

    private static Label MakeLabel(string text, int x, int y)
    {
        return new Label
        {
            Text = text,
            Location = new Point(x, y),
            Size = new Size(110, 22),
            ForeColor = Color.FromArgb(51, 65, 85)
        };
    }

    private static string EscapeJson(string value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        return value
            .Replace("\\", "\\\\")
            .Replace("\"", "\\\"")
            .Replace("\r", "\\r")
            .Replace("\n", "\\n");
    }

    private void OnSaveClick(object sender, EventArgs e)
    {
        _saveButton.Enabled = false;
        _statusLabel.ForeColor = Color.FromArgb(30, 64, 175);
        _statusLabel.Text = "Submitting...";
        Application.DoEvents();

        string payload = string.Format(
            "{{\"title\":\"{0}\",\"owner\":\"{1}\",\"op_id\":\"{2}\",\"scenario\":\"{3}\"}}",
            EscapeJson(_titleBox.Text),
            EscapeJson(_ownerBox.Text),
            EscapeJson(_opIdBox.Text),
            EscapeJson(_scenario)
        );

        try
        {
            var url = string.Format("http://127.0.0.1:{0}/api/tickets", _port);
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "POST";
            req.ContentType = "application/json; charset=utf-8";
            req.Timeout = 5000;
            req.KeepAlive = false;

            byte[] body = Encoding.UTF8.GetBytes(payload);
            using (var stream = req.GetRequestStream())
            {
                stream.Write(body, 0, body.Length);
            }

            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
            {
                string respText = reader.ReadToEnd();
                if ((int)resp.StatusCode == 200)
                {
                    _statusLabel.ForeColor = Color.FromArgb(22, 163, 74);
                    _statusLabel.Text = respText.Contains("\"deduplicated\":true")
                        ? "Saved! (Idempotent replay)"
                        : "Saved!";
                }
                else
                {
                    _statusLabel.ForeColor = Color.FromArgb(220, 38, 38);
                    _statusLabel.Text = "HTTP " + (int)resp.StatusCode;
                }
            }
        }
        catch (Exception ex)
        {
            _statusLabel.ForeColor = Color.FromArgb(217, 119, 6);
            _statusLabel.Text = "Connection lost after submit: " + ex.GetType().Name;
        }
        finally
        {
            _saveButton.Enabled = true;
        }
    }
}
