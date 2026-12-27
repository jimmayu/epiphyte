# Reviewer check for the Windows PowerShell paste blocks.
# Users do not need this file. It extracts each recipe paste, feeds the
# published test inputs (including Read-Host -AsSecureString), and checks
# the frozen vectors. Run under Windows PowerShell 5.1 and PowerShell 7.
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
if (-not $root) { $root = (Get-Location).Path }
Set-Location $root

$edition = $PSVersionTable.PSEdition
if (-not $edition) { $edition = 'Desktop' }
$psMajor = [int]$PSVersionTable.PSVersion.Major
$psMinor = [int]$PSVersionTable.PSVersion.Minor
if ($edition -eq 'Desktop') {
  Write-Output ("Windows PowerShell {0}.{1}" -f $psMajor, $psMinor)
} else {
  Write-Output ("PowerShell {0}" -f $psMajor)
}

function Fail([string]$Message) {
  throw $Message
}

function Get-MarkdownFences([string]$Path, [string]$Language) {
  $tick = [string][char]0x60
  $fence = $tick + $tick + $tick
  $open = $fence + $Language
  $lines = [IO.File]::ReadAllLines($Path)
  $blocks = New-Object System.Collections.Generic.List[string]
  $in = $false
  $buf = New-Object System.Text.StringBuilder
  foreach ($line in $lines) {
    if (-not $in) {
      if ($line -eq $open) {
        $in = $true
        [void]$buf.Remove(0, $buf.Length)
      }
    } elseif ($line -eq $fence) {
      $in = $false
      $blocks.Add($buf.ToString())
    } else {
      [void]$buf.AppendLine($line)
    }
  }
  if ($in) { Fail ("unclosed fence in {0}" -f $Path) }
  return $blocks
}

function Get-FenceContaining([string]$Path, [string]$Language, [string]$Needle) {
  $blocks = Get-MarkdownFences $Path $Language
  foreach ($block in $blocks) {
    if (([string]$block).IndexOf($Needle) -ge 0) { return [string]$block }
  }
  Fail ("{0} is missing a {1} paste containing {2}" -f $Path, $Language, $Needle)
}

function Convert-HexToBytes([string]$Hex) {
  $Hex = ($Hex -replace '\s', '')
  if (($Hex.Length % 2) -ne 0) { Fail 'odd hex length' }
  $bytes = New-Object byte[] ($Hex.Length / 2)
  for ($i = 0; $i -lt $bytes.Length; $i++) {
    $bytes[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16)
  }
  return $bytes
}

function Test-BytesEqual($Left, $Right) {
  if ($Left.Length -ne $Right.Length) { return $false }
  for ($i = 0; $i -lt $Left.Length; $i++) {
    if ($Left[$i] -ne $Right[$i]) { return $false }
  }
  return $true
}

function Convert-OutputText($Raw) {
  if ($null -eq $Raw) { return '' }
  if ($Raw -is [System.Array]) {
    $parts = New-Object System.Collections.ArrayList
    foreach ($item in $Raw) {
      if ($null -ne $item) { [void]$parts.Add([string]$item) }
    }
    return (($parts.ToArray()) -join "`n").Trim()
  }
  return ([string]$Raw).Trim()
}

$script:SecureAnswers = New-Object System.Collections.Queue
$script:PlainAnswers = New-Object System.Collections.Queue

function Read-Host {
  [CmdletBinding()]
  param(
    [Parameter(Position = 0)]
    [string]$Prompt,
    [switch]$AsSecureString
  )
  if ($AsSecureString) {
    if ($script:SecureAnswers.Count -lt 1) { Fail 'Read-Host -AsSecureString had no test input' }
    $value = [string]$script:SecureAnswers.Dequeue()
    return ConvertTo-SecureString -String $value -AsPlainText -Force
  }
  if ($script:PlainAnswers.Count -lt 1) { Fail 'Read-Host had no test input' }
  return [string]$script:PlainAnswers.Dequeue()
}

function Invoke-Paste([string]$Code) {
  $sb = [scriptblock]::Create($Code)
  return Convert-OutputText (& $sb)
}

function Clear-Answers {
  $script:SecureAnswers.Clear()
  $script:PlainAnswers.Clear()
}

# --- sha256-file ---
$shaRecipe = Join-Path (Join-Path $root 'recipes') (Join-Path 'hash' 'sha256-file.md')
$shaPaste = Get-FenceContaining $shaRecipe 'powershell' 'Get-FileHash -Algorithm SHA256 -LiteralPath $File'
$shaText = [IO.File]::ReadAllText($shaRecipe)
if (-not $shaText.Contains('(Get-FileHash -Algorithm SHA256 -LiteralPath $File).Hash.ToLower()')) {
  Fail 'sha256-file recipe is missing the Get-FileHash paste'
}
if (-not $shaText.Contains('c4ad2c6f007b94e68d0b0422712ab02a820ff4c0a6aea03808cd864cdf985bc4')) {
  Fail 'sha256-file recipe is missing the hello vector'
}
if (-not $shaText.Contains('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')) {
  Fail 'sha256-file recipe is missing the empty-file vector'
}

$shaDir = Join-Path ([IO.Path]::GetTempPath()) ('epiphyte-sha-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($shaDir)
try {
  Set-Location $shaDir
  $hello = Join-Path (Get-Location) 'hello.txt'
  [IO.File]::WriteAllBytes($hello, [Text.Encoding]::ASCII.GetBytes("hello epiphyte`n"))
  $empty = Join-Path (Get-Location) 'empty.bin'
  [IO.File]::WriteAllBytes($empty, (New-Object byte[] 0))
  $spaced = Join-Path (Get-Location) 'spaced name.txt'
  [IO.File]::WriteAllBytes($spaced, [Text.Encoding]::ASCII.GetBytes('abc'))
  $zero = Join-Path (Get-Location) 'zero.bin'
  [IO.File]::WriteAllBytes($zero, [byte[]](0x61, 0x00, 0x62, 0x0a))

  function Get-RecipeHash([string]$FilePath) {
    $File = $FilePath
    $code = $shaPaste.Replace("`$File = 'secret.txt'", ("`$File = '{0}'" -f $FilePath.Replace("'", "''")))
    return Invoke-Paste $code
  }

  $helloHash = Get-RecipeHash $hello
  $emptyHash = Get-RecipeHash $empty
  $spacedHash = Get-RecipeHash $spaced
  $zeroHash = Get-RecipeHash $zero
  $helloAgain = Get-RecipeHash $hello

  Write-Output ("sha256 hello {0}" -f $helloHash)
  if ($helloHash -ne 'c4ad2c6f007b94e68d0b0422712ab02a820ff4c0a6aea03808cd864cdf985bc4') {
    Fail ("hello hash mismatch: {0}" -f $helloHash)
  }
  if ($helloAgain -ne $helloHash) { Fail 'same file hashed twice did not match' }
  if ($emptyHash -ne 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855') {
    Fail ("empty hash mismatch: {0}" -f $emptyHash)
  }
  if ($spacedHash -ne 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad') {
    Fail ("spaced-name hash mismatch: {0}" -f $spacedHash)
  }
  if ($zeroHash -ne '3a100994c4e38751871e6e8eef9adad2b20177fdeaf650daacdcd74f4c9421e3') {
    Fail ("zero-byte hash mismatch: {0}" -f $zeroHash)
  }
  if ($helloHash -notmatch '^[0-9a-f]{64}$') { Fail 'hash is not 64 lowercase hex characters' }

  $flip = Join-Path (Get-Location) 'hello-flip.txt'
  [IO.File]::WriteAllBytes($flip, [Text.Encoding]::ASCII.GetBytes("hello epiphyte`r"))
  $flipHash = Get-RecipeHash $flip
  if ($flipHash -eq $helloHash) { Fail 'changed newline did not change the hash' }

  Write-Output 'sha256-file.ps1: ok'
} finally {
  Set-Location $root
  Remove-Item -LiteralPath $shaDir -Recurse -Force -ErrorAction SilentlyContinue
}

# --- random-charset ---
$randRecipe = Join-Path (Join-Path $root 'recipes') (Join-Path 'passwords' 'random-charset.md')
$randPaste = Get-FenceContaining $randRecipe 'powershell' 'RandomNumberGenerator'
$alph = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#%^*_+-=?'
if ($alph.Length -ne 73) { Fail 'alphabet length is not 73' }
$randText = [IO.File]::ReadAllText($randRecipe)
if (-not $randText.Contains($alph)) { Fail 'random-charset recipe is missing the alphabet' }

function Test-Alphabet([string]$Password) {
  if ($Password.Length -ne 20) { Fail ("random password length is {0}, want 20" -f $Password.Length) }
  foreach ($ch in $Password.ToCharArray()) {
    if ($alph.IndexOf($ch) -lt 0) { Fail ("character not in alphabet: {0}" -f $ch) }
  }
}

$randA = Invoke-Paste $randPaste
$randB = Invoke-Paste $randPaste
Write-Output ("random-charset length {0} and {1}" -f $randA.Length, $randB.Length)
Test-Alphabet $randA
Test-Alphabet $randB
if ($randA -eq $randB) { Fail 'two random-charset runs produced the same password' }
Write-Output 'random-charset.ps1: ok'

# --- epiphyte-pw-1 ---
$pwRecipe = Join-Path (Join-Path $root 'recipes') (Join-Path 'passwords' 'epiphyte-pw-1.md')
$pwPaste = Get-FenceContaining $pwRecipe 'powershell' 'Read-Host ''Master passphrase'' -AsSecureString'
$pwWant = '*d0^ys#+BZ#Fu50rd-EM'
$pwText = [IO.File]::ReadAllText($pwRecipe)
if (-not $pwText.Contains($pwWant)) { Fail 'epiphyte-pw-1 recipe is missing the published password' }
if (-not $pwText.Contains('[Security.Cryptography.HashAlgorithmName]::SHA256')) {
  Fail 'epiphyte-pw-1 Windows paste is missing HashAlgorithmName.SHA256'
}

Clear-Answers
$script:SecureAnswers.Enqueue('test-master')
$script:PlainAnswers.Enqueue('example.com')
$pwGot = Invoke-Paste $pwPaste
Write-Output ("epiphyte-pw-1 password {0}" -f $pwGot)
if ($pwGot -ne $pwWant) { Fail ("epiphyte-pw-1 mismatch: {0}" -f $pwGot) }

Clear-Answers
$script:SecureAnswers.Enqueue('test-master')
$script:PlainAnswers.Enqueue('example.com')
$pwAgain = Invoke-Paste $pwPaste
if ($pwAgain -ne $pwWant) { Fail 'epiphyte-pw-1 second run did not match the vector' }

Clear-Answers
$script:SecureAnswers.Enqueue('test-master')
$script:PlainAnswers.Enqueue('example.org')
$pwOther = Invoke-Paste $pwPaste
if ($pwOther -eq $pwWant) { Fail 'changed keyword did not change the password' }
if ($pwOther.Length -ne 20) { Fail 'changed-keyword password length is not 20' }

Write-Output 'epiphyte-pw-1.ps1: ok'

# --- epiphyte-file-1 ---
$fileRecipe = Join-Path (Join-Path $root 'recipes') (Join-Path 'files' 'epiphyte-file-1.md')
$encPaste = Get-FenceContaining $fileRecipe 'powershell' 'CreateEncryptor'
$decPaste = Get-FenceContaining $fileRecipe 'powershell' 'CreateDecryptor'
$fileText = [IO.File]::ReadAllText($fileRecipe)
$vec = '53616c7465645f5f01020380ff7f0010a4a6fbaa4cfd5fb4f2396fd41b0df7bd6b434a4f44215e8d01e97dad390848ea'
if (-not $fileText.Contains($vec)) { Fail 'epiphyte-file-1 recipe is missing the fixed-salt ciphertext' }
if (-not $fileText.Contains('[Array]::Copy')) { Fail 'epiphyte-file-1 recipe is missing Array::Copy' }
if ($fileText.Contains('$header + $salt + $cipher')) { Fail 'recipe still concatenates byte arrays with +' }

$fileDir = Join-Path ([IO.Path]::GetTempPath()) ('epiphyte-file-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($fileDir)
try {
  Set-Location $fileDir
  $plainPath = Join-Path (Get-Location) 'plain.txt'
  [IO.File]::WriteAllBytes($plainPath, [Text.Encoding]::ASCII.GetBytes("hello epiphyte file/1`n"))
  $encPath = Join-Path (Get-Location) 'plain.txt.enc'
  $outPath = Join-Path (Get-Location) 'plain.out'

  $In = $plainPath
  $Out = $encPath
  Clear-Answers
  $script:SecureAnswers.Enqueue('test-passphrase-not-real')
  $encCode = "`$In = '$($In.Replace("'", "''"))'`n`$Out = 'plain.txt.enc'`n" + $encPaste
  [void](Invoke-Paste $encCode)

  if (-not [IO.File]::Exists($encPath)) { Fail 'encrypt paste did not write the ciphertext' }
  $blob = [IO.File]::ReadAllBytes($encPath)
  if ($blob.Length -lt 16) { Fail 'ciphertext shorter than Salted__ header' }
  $magic = [Text.Encoding]::ASCII.GetString($blob, 0, 8)
  if ($magic -ne 'Salted__') { Fail ("encrypt magic is {0}" -f $magic) }

  Clear-Answers
  $script:SecureAnswers.Enqueue('test-passphrase-not-real')
  $decCode = "`$In = 'plain.txt.enc'`n`$Out = 'plain.out'`n" + $decPaste
  [void](Invoke-Paste $decCode)
  $round = [IO.File]::ReadAllBytes($outPath)
  $plainBytes = [IO.File]::ReadAllBytes($plainPath)
  if (-not (Test-BytesEqual $round $plainBytes)) { Fail 'Windows encrypt/decrypt round trip did not match' }

  # Frozen vector: decrypt the published OpenSSL Salted__ bytes.
  $vecPath = Join-Path (Get-Location) 'vector.enc'
  [IO.File]::WriteAllBytes($vecPath, (Convert-HexToBytes $vec))
  $vecOut = Join-Path (Get-Location) 'vector.out'
  Clear-Answers
  $script:SecureAnswers.Enqueue('test-passphrase-not-real')
  $vecCode = "`$In = 'vector.enc'`n`$Out = 'vector.out'`n" + $decPaste
  [void](Invoke-Paste $vecCode)
  $vecPlain = [IO.File]::ReadAllBytes($vecOut)
  if (-not (Test-BytesEqual $vecPlain $plainBytes)) {
    Fail 'Windows decrypt of the frozen ciphertext did not recover the plaintext'
  }

  # Wrong passphrase must throw and must not be treated as success.
  $badOut = Join-Path (Get-Location) 'bad.out'
  Clear-Answers
  $script:SecureAnswers.Enqueue('wrong-passphrase')
  $badCode = "`$In = 'vector.enc'`n`$Out = 'bad.out'`n" + $decPaste
  $threw = $false
  try {
    [void](Invoke-Paste $badCode)
  } catch {
    $threw = $true
  }
  if (-not $threw) { Fail 'wrong passphrase decrypt did not throw' }

  Write-Output 'epiphyte-file-1.ps1: ok'
} finally {
  Set-Location $root
  Remove-Item -LiteralPath $fileDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output 'windows.ps1: ok'
