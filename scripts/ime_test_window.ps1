Add-Type -AssemblyName System.Windows.Forms

$form = New-Object System.Windows.Forms.Form
$form.Text = 'IME Probe Window'
$form.Width = 720
$form.Height = 220
$form.StartPosition = 'CenterScreen'
$form.TopMost = $true
$form.ShowInTaskbar = $true

$text = New-Object System.Windows.Forms.TextBox
$text.Multiline = $true
$text.Dock = 'Fill'
$text.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 14)
$form.Controls.Add($text)

$form.Add_Shown({ $text.Focus() })
$form.Add_Activated({ $text.Focus() })
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 500
$timer.Add_Tick({
    if (-not $form.ContainsFocus) { return }
})
$timer.Start()
[System.Windows.Forms.Application]::Run($form)
