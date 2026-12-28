@echo off
setlocal
title RVCE Always-On Guard v2.0.1 [Low-RAM / Low-Battery Engine]
color 0A

set "RVCE_VER=2.0.1"
set "RVCE_DIR=%LOCALAPPDATA%\RVCEAlwaysOn"
set "RVCE_EXE=%RVCE_DIR%\rvce_guard.exe"
set "RVCE_VER_FILE=%RVCE_DIR%\rvce_guard.ver"
set "RVCE_BAT_PATH=%~f0"

if not exist "%RVCE_DIR%" mkdir "%RVCE_DIR%" >nul 2>&1

set "NEED_BUILD=1"
if exist "%RVCE_EXE%" if exist "%RVCE_VER_FILE%" (
    set /p CURR_VER=<"%RVCE_VER_FILE%"
)
if defined CURR_VER if "%CURR_VER%"=="%RVCE_VER%" set "NEED_BUILD=0"

if "%NEED_BUILD%"=="1" (
    echo [BUILD] Compiling lightweight native rvce_guard.exe v%RVCE_VER% ^(one-time, ~1s^)...
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $dir=$env:RVCE_DIR; $cs=Join-Path $dir 'rvce_guard.cs'; $exe=$env:RVCE_EXE; $vf=$env:RVCE_VER_FILE; $csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'; if(-not (Test-Path $csc)){$csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe'}; $raw=[IO.File]::ReadAllText($env:RVCE_BAT_PATH,[Text.Encoding]::UTF8); $m1='// RVCE_'+'CS_BEGIN'; $m2='// RVCE_'+'CS_END'; $i1=$raw.IndexOf($m1); $i2=$raw.LastIndexOf($m2); if($i1 -lt 0 -or $i2 -le $i1){throw 'Embedded C# source markers missing'}; $src=$raw.Substring($i1+$m1.Length,$i2-$i1-$m1.Length); [IO.File]::WriteAllText($cs,$src,(New-Object Text.UTF8Encoding($false))); $tmpExe=$exe+'.new'; & $csc /nologo /optimize+ /target:exe /r:System.dll /r:System.Xml.dll /r:System.Security.dll /out:$tmpExe $cs; if($LASTEXITCODE -ne 0){throw 'csc compile failed'}; Remove-Item $cs -Force -ErrorAction SilentlyContinue; try { Move-Item $tmpExe $exe -Force } catch { throw 'Old rvce_guard.exe is still running. Close the old RVCE Always-On black window first, then re-run!' }; [IO.File]::WriteAllText($vf,$env:RVCE_VER,(New-Object Text.ASCIIEncoding))"
    if errorlevel 1 (
        echo [ERROR] Failed to compile rvce_guard.exe. Make sure .NET Framework 4.x is present.
        if /I not "%~1"=="--selftest" if /I not "%~1"=="--status" if /I not "%~1"=="--soak" pause
        exit /b 1
    )
)

"%RVCE_EXE%" %*
set "RVCE_EXIT=%ERRORLEVEL%"

if /I not "%~1"=="--selftest" if /I not "%~1"=="--status" if /I not "%~1"=="--soak" (
    echo.
    echo ============================================================================
    echo   RVCE Always-On Guard stopped. Your Wi-Fi and sleep are back to NORMAL.
    echo ============================================================================
    pause
)
exit /b %RVCE_EXIT%

// RVCE_CS_BEGIN
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Xml;

namespace RvceAlwaysOn
{
    public sealed class CredData
    {
        public string UserName;
        public byte[] ProtectedPassword;
    }

    public sealed class WlanInfo
    {
        public bool Present;
        public Guid InterfaceGuid;
        public int State; // WlanInterfaceState
        public string StateName = "disconnected";
        public string Ssid = "";
        public int Signal;
        public string Band = "";
        public bool RadioOff;
    }

    public sealed class IpInfo
    {
        public string Ip = "";
        public string Gateway = "";
    }

    public sealed class HttpRawResult
    {
        public bool Ok;
        public int StatusCode;
        public string Body = "";
        public string Error = "";
    }

    public sealed class ProbeResult
    {
        public string Status = "OFFLINE";
        public string Detail = "";
    }

    public sealed class LiveResult
    {
        public bool Ok;
        public string Ack = "error";
        public string Message = "";
    }

    public sealed class LoginResult
    {
        public bool Ok;
        public string Status = "ERROR";
        public string Message = "";
    }

    internal static class NativeMethods
    {
        public const uint ES_CONTINUOUS = 0x80000000;
        public const uint ES_SYSTEM_REQUIRED = 0x00000001;

        public const int STD_INPUT_HANDLE = -10;
        public const uint ENABLE_QUICK_EDIT_MODE = 0x0040;
        public const uint ENABLE_EXTENDED_FLAGS = 0x0080;

        public const uint WLAN_INTF_OPCODE_RADIO_STATE = 4;
        public const uint WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7;
        public const uint WLAN_INTF_OPCODE_CHANNEL_NUMBER = 8;

        public const int DOT11_RADIO_STATE_ON = 1;
        public const int DOT11_RADIO_STATE_OFF = 2;

        public const int WLAN_STATE_NOT_READY = 0;
        public const int WLAN_STATE_CONNECTED = 1;
        public const int WLAN_STATE_DISCONNECTED = 4;
        public const int WLAN_STATE_ASSOCIATING = 5;
        public const int WLAN_STATE_DISCOVERING = 6;
        public const int WLAN_STATE_AUTHENTICATING = 7;

        public delegate bool ConsoleCtrlDelegate(int ctrlType);

        [StructLayout(LayoutKind.Sequential)]
        public struct SYSTEM_POWER_STATUS
        {
            public byte ACLineStatus;        // 0=Battery, 1=AC, 255=Unknown
            public byte BatteryFlag;
            public byte BatteryLifePercent;  // 0..100, 255=Unknown
            public byte SystemStatusFlag;
            public int BatteryLifeTime;
            public int BatteryFullLifeTime;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct WLAN_INTERFACE_INFO
        {
            public Guid InterfaceGuid;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string strInterfaceDescription;
            public int isState;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct DOT11_SSID
        {
            public uint uSSIDLength;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
            public byte[] ucSSID;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct WLAN_ASSOCIATION_ATTRIBUTES
        {
            public DOT11_SSID dot11Ssid;
            public uint dot11BssType;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
            public byte[] dot11Bssid;
            public uint dot11PhyType;
            public uint uDot11PhyIndex;
            public uint wlanSignalQuality;
            public uint ulRxRate;
            public uint ulTxRate;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct WLAN_SECURITY_ATTRIBUTES
        {
            public int bSecurityEnabled;
            public int bOneXEnabled;
            public uint dot11AuthAlgorithm;
            public uint dot11CipherAlgorithm;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct WLAN_CONNECTION_ATTRIBUTES
        {
            public int isState;
            public int wlanConnectionMode;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string strProfileName;
            public WLAN_ASSOCIATION_ATTRIBUTES wlanAssociationAttributes;
            public WLAN_SECURITY_ATTRIBUTES wlanSecurityAttributes;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct WLAN_AVAILABLE_NETWORK
        {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string strProfileName;
            public DOT11_SSID dot11Ssid;
            public uint dot11BssType;
            public uint uNumberOfBssids;
            public int bNetworkConnectable;
            public uint wlanNotConnectableReason;
            public uint uNumberOfPhyTypes;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
            public uint[] dot11PhyTypes;
            public int bMorePhyTypes;
            public uint wlanSignalQuality;
            public int bSecurityEnabled;
            public uint dot11DefaultAuthAlgorithm;
            public uint dot11DefaultCipherAlgorithm;
            public uint dwFlags;
            public uint dwReserved;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct WLAN_CONNECTION_PARAMETERS
        {
            public int wlanConnectionMode;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string strProfile;
            public IntPtr pDot11Ssid;
            public IntPtr pDesiredBssidList;
            public int dot11BssType;
            public uint dwFlags;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint SetThreadExecutionState(uint esFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr GetStdHandle(int nStdHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate handler, bool add);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS sps);

        [DllImport("wlanapi.dll")]
        public static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);

        [DllImport("wlanapi.dll")]
        public static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

        [DllImport("wlanapi.dll")]
        public static extern void WlanFreeMemory(IntPtr pMemory);

        [DllImport("wlanapi.dll")]
        public static extern uint WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);

        [DllImport("wlanapi.dll")]
        public static extern uint WlanQueryInterface(
            IntPtr hClientHandle,
            ref Guid pInterfaceGuid,
            uint opCode,
            IntPtr pReserved,
            out uint pdwDataSize,
            out IntPtr ppData,
            out uint pWlanOpcodeValueType);

        [DllImport("wlanapi.dll")]
        public static extern uint WlanGetAvailableNetworkList(
            IntPtr hClientHandle,
            ref Guid pInterfaceGuid,
            uint dwFlags,
            IntPtr pReserved,
            out IntPtr ppAvailableNetworkList);

        [DllImport("wlanapi.dll")]
        public static extern uint WlanScan(
            IntPtr hClientHandle,
            ref Guid pInterfaceGuid,
            IntPtr pDot11Ssid,
            IntPtr pIeData,
            IntPtr pReserved);

        [DllImport("wlanapi.dll")]
        public static extern uint WlanConnect(
            IntPtr hClientHandle,
            ref Guid pInterfaceGuid,
            ref WLAN_CONNECTION_PARAMETERS pConnectionParameters,
            IntPtr pReserved);

        [DllImport("wlanapi.dll")]
        public static extern uint WlanGetProfile(
            IntPtr hClientHandle,
            ref Guid pInterfaceGuid,
            [MarshalAs(UnmanagedType.LPWStr)] string strProfileName,
            IntPtr pReserved,
            out IntPtr pstrProfileXml,
            ref uint pdwFlags,
            out uint pdwGrantedAccess);

        [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
        public static extern uint DnsFlushResolverCache();

        public static bool DisableQuickEdit()
        {
            try
            {
                IntPtr hIn = GetStdHandle(STD_INPUT_HANDLE);
                uint mode;
                if (!GetConsoleMode(hIn, out mode)) return false;
                mode &= ~ENABLE_QUICK_EDIT_MODE;
                mode |= ENABLE_EXTENDED_FLAGS;
                return SetConsoleMode(hIn, mode);
            }
            catch
            {
                return false;
            }
        }
    }

    public static class GuardCore
    {
        public const string TargetSsid = "RVCE";
        public const string InterfaceName = "Wi-Fi";
        public const string PortalBaseUrl = "https://rvce-fw.rvce.edu.in:8090";
        private const int MaxLogBytes = 1048576;
        private const int MaxHttpBytes = 65536;
        private static readonly int[] BackoffSeconds = { 15, 30, 60, 120, 180 };

        private static readonly Regex PermanentAuthRegex = new Regex(
            @"invalid\s+(user\s*name|user|pass\s*word|pass|cred)|incorrect\s+(user\s*name|user|pass\s*word|pass|cred)|wrong\s+(user\s*name|user|pass\s*word|pass|cred)|bad\s+password|authentication\s+failed|login\s+failed|account\s+(is\s+|has\s+been\s+|was\s+)?(disabled|locked|expired|suspended)|not\s+registered|access\s+denied",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex TransientAuthRegex = new Regex(
            @"maximum\s+login\s+limit|limit\s+reached|already\s+logged\s+in|too\s+many\s+(sessions|requests|attempts|logins)|try\s+again|server\s+(busy|error|unavailable)|timed?\s*out|temporary|please\s+wait|network\s+error",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly UTF8Encoding Utf8NoBom = new UTF8Encoding(false);
        private static readonly object LogLock = new object();

        public static string AppDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "RVCEAlwaysOn");
        public static string CredsPath { get { return Path.Combine(AppDir, "creds.xml"); } }
        public static string LogPath { get { return Path.Combine(AppDir, "session_guard.log"); } }

        private static readonly ManualResetEvent WakeEvent = new ManualResetEvent(false);
        private static volatile bool _stopRequested = false;
        private static NativeMethods.ConsoleCtrlDelegate _ctrlHandler; // Rooted to avoid GC
        private static IntPtr _wlanHandle = IntPtr.Zero;
        private static readonly object WlanLock = new object();
        private static bool _keepAwakeOn = false;
        private static NetworkAvailabilityChangedEventHandler _netAvailHandler;
        private static NetworkAddressChangedEventHandler _netAddrHandler;

        public static void EnsureAppDir(string dirPath)
        {
            if (!Directory.Exists(dirPath))
                Directory.CreateDirectory(dirPath);
            try
            {
                string me = WindowsIdentity.GetCurrent().Name;
                DirectorySecurity sec = new DirectorySecurity();
                sec.SetAccessRuleProtection(true, false);
                sec.AddAccessRule(new FileSystemAccessRule(
                    me,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                Directory.SetAccessControl(dirPath, sec);
            }
            catch { }
        }

        public static void WriteLog(string logFile, string level, string message, ConsoleColor color, bool silent)
        {
            DateTime now = DateTime.Now;
            string line = "[" + now.ToString("yyyy-MM-dd HH:mm:ss") + "] [" + level + "] " + message;
            lock (LogLock)
            {
                try
                {
                    string dir = Path.GetDirectoryName(logFile);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                        Directory.CreateDirectory(dir);
                    FileInfo fi = new FileInfo(logFile);
                    if (fi.Exists && fi.Length > MaxLogBytes)
                    {
                        string rot = logFile + ".1";
                        if (File.Exists(rot)) File.Delete(rot);
                        File.Move(logFile, rot);
                    }
                    using (FileStream fs = new FileStream(logFile, FileMode.Append, FileAccess.Write, FileShare.Read))
                    using (StreamWriter sw = new StreamWriter(fs, Utf8NoBom))
                    {
                        sw.WriteLine(line);
                        sw.Flush();
                    }
                }
                catch { }
            }
            if (!silent)
            {
                try
                {
                    ConsoleColor prev = Console.ForegroundColor;
                    Console.ForegroundColor = color;
                    Console.WriteLine("[" + now.ToString("HH:mm:ss") + "] [" + level + "] " + message);
                    Console.ForegroundColor = prev;
                }
                catch
                {
                    Console.WriteLine("[" + now.ToString("HH:mm:ss") + "] [" + level + "] " + message);
                }
            }
        }

        private static void SetTitle(string text)
        {
            try { Console.Title = text; } catch { }
        }

        private static void SetKeepAwake(bool enabled)
        {
            if (enabled == _keepAwakeOn) return;
            uint flags = enabled
                ? (NativeMethods.ES_CONTINUOUS | NativeMethods.ES_SYSTEM_REQUIRED)
                : NativeMethods.ES_CONTINUOUS;
            NativeMethods.SetThreadExecutionState(flags);
            _keepAwakeOn = enabled;
        }

        public static string ExtractXmlTagValue(string xml, string tagName)
        {
            if (string.IsNullOrEmpty(xml) || string.IsNullOrEmpty(tagName)) return "";
            string open = "<" + tagName;
            string close = "</" + tagName + ">";
            int start = xml.IndexOf(open, StringComparison.OrdinalIgnoreCase);
            if (start < 0) return "";
            int gt = xml.IndexOf('>', start + open.Length);
            if (gt < 0) return "";
            int end = xml.IndexOf(close, gt + 1, StringComparison.OrdinalIgnoreCase);
            if (end < 0) return "";
            string inner = xml.Substring(gt + 1, end - gt - 1).Trim();
            const string cdataStart = "<![CDATA[";
            const string cdataEnd = "]]>";
            if (inner.StartsWith(cdataStart, StringComparison.Ordinal) && inner.EndsWith(cdataEnd, StringComparison.Ordinal))
            {
                inner = inner.Substring(cdataStart.Length, inner.Length - cdataStart.Length - cdataEnd.Length).Trim();
            }
            return inner;
        }

        public static string ClassifyAuthMessage(string message)
        {
            if (string.IsNullOrWhiteSpace(message)) return "transient";
            if (TransientAuthRegex.IsMatch(message)) return "transient";
            if (PermanentAuthRegex.IsMatch(message)) return "permanent";
            return "transient";
        }

        public static string HexFromBytes(byte[] data)
        {
            char[] c = new char[data.Length * 2];
            const string hex = "0123456789abcdef";
            for (int i = 0; i < data.Length; i++)
            {
                byte b = data[i];
                c[i * 2] = hex[b >> 4];
                c[i * 2 + 1] = hex[b & 0xF];
            }
            return new string(c);
        }

        public static byte[] BytesFromHex(string hex)
        {
            string s = hex.Trim();
            if ((s.Length % 2) != 0) throw new FormatException("Odd hex length");
            byte[] data = new byte[s.Length / 2];
            for (int i = 0; i < data.Length; i++)
                data[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
            return data;
        }

        // Compatible with PowerShell Export-Clixml PSCredential format!
        public static CredData LoadDpapiCreds(string path)
        {
            if (!File.Exists(path)) return null;
            try
            {
                XmlDocument doc = new XmlDocument();
                doc.XmlResolver = null;
                doc.Load(path);
                XmlNamespaceManager ns = new XmlNamespaceManager(doc.NameTable);
                ns.AddNamespace("p", "http://schemas.microsoft.com/powershell/2004/04");
                XmlNode userNode = doc.SelectSingleNode("//p:S[@N='UserName']", ns);
                XmlNode passNode = doc.SelectSingleNode("//p:SS[@N='Password']", ns);
                if (userNode == null || passNode == null) return null;
                string user = userNode.InnerText.Trim();
                string hex = passNode.InnerText.Trim();
                if (string.IsNullOrEmpty(user) || string.IsNullOrEmpty(hex)) return null;
                byte[] enc = BytesFromHex(hex);
                // Sanity decrypt check so corrupted/wrong-user creds.xml is detected immediately
                byte[] dec = ProtectedData.Unprotect(enc, null, DataProtectionScope.CurrentUser);
                Array.Clear(dec, 0, dec.Length);
                return new CredData { UserName = user, ProtectedPassword = enc };
            }
            catch (Exception ex)
            {
                WriteLog(LogPath, "WARN", "Could not decrypt creds.xml: " + ex.Message, ConsoleColor.Yellow, false);
                return null;
            }
        }

        public static void SaveDpapiCreds(string path, string userName, byte[] plainUtf16PasswordBytes)
        {
            byte[] enc = ProtectedData.Protect(plainUtf16PasswordBytes, null, DataProtectionScope.CurrentUser);
            string hex = HexFromBytes(enc);
            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) EnsureAppDir(dir);

            XmlWriterSettings settings = new XmlWriterSettings();
            settings.Encoding = new UTF8Encoding(false);
            settings.Indent = true;

            string tmp = path + ".tmp";
            using (FileStream fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            using (XmlWriter xw = XmlWriter.Create(fs, settings))
            {
                xw.WriteStartElement("Objs", "http://schemas.microsoft.com/powershell/2004/04");
                xw.WriteAttributeString("Version", "1.1.0.1");
                xw.WriteStartElement("Obj");
                xw.WriteAttributeString("RefId", "0");
                xw.WriteStartElement("TN");
                xw.WriteAttributeString("RefId", "0");
                xw.WriteElementString("T", "System.Management.Automation.PSCredential");
                xw.WriteElementString("T", "System.Object");
                xw.WriteEndElement();
                xw.WriteElementString("ToString", "System.Management.Automation.PSCredential");
                xw.WriteStartElement("Props");
                xw.WriteStartElement("S");
                xw.WriteAttributeString("N", "UserName");
                xw.WriteString(userName);
                xw.WriteEndElement();
                xw.WriteStartElement("SS");
                xw.WriteAttributeString("N", "Password");
                xw.WriteString(hex);
                xw.WriteEndElement();
                xw.WriteEndElement();
                xw.WriteEndElement();
                xw.WriteEndElement();
                xw.Flush();
            }
            if (File.Exists(path)) File.Replace(tmp, path, null);
            else File.Move(tmp, path);

            try
            {
                string me = WindowsIdentity.GetCurrent().Name;
                FileSecurity sec = new FileSecurity();
                sec.SetAccessRuleProtection(true, false);
                sec.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl, AccessControlType.Allow));
                File.SetAccessControl(path, sec);
            }
            catch { }
        }

        private static string ReadPasswordMasked()
        {
            StringBuilder sb = new StringBuilder();
            while (true)
            {
                ConsoleKeyInfo k = Console.ReadKey(true);
                if (k.Key == ConsoleKey.Enter)
                {
                    Console.WriteLine();
                    break;
                }
                if (k.Key == ConsoleKey.Backspace)
                {
                    if (sb.Length > 0)
                    {
                        sb.Length--;
                        Console.Write("\b \b");
                    }
                }
                else if (!char.IsControl(k.KeyChar))
                {
                    sb.Append(k.KeyChar);
                    Console.Write('*');
                }
            }
            return sb.ToString();
        }

        private static CredData SaveDpapiCredsInteractive()
        {
            EnsureAppDir(AppDir);
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("  --- Sophos Portal Login Setup (Encrypted Locally via Windows DPAPI) ---");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine("  Saved strictly to: " + CredsPath);
            Console.WriteLine("  Only your Windows login can decrypt it. Never stored in plaintext.");
            Console.ResetColor();
            Console.WriteLine();

            string user = "";
            while (string.IsNullOrWhiteSpace(user))
            {
                Console.Write("  Enter RVCE Sophos Username: ");
                user = (Console.ReadLine() ?? "").Trim();
            }
            string pass = "";
            while (pass.Length == 0)
            {
                Console.Write("  Enter RVCE Sophos Password (hidden): ");
                pass = ReadPasswordMasked();
                if (pass.Length == 0)
                    Console.WriteLine("  Password cannot be empty.");
            }
            byte[] plainBytes = Encoding.Unicode.GetBytes(pass);
            try
            {
                SaveDpapiCreds(CredsPath, user, plainBytes);
            }
            finally
            {
                Array.Clear(plainBytes, 0, plainBytes.Length);
                pass = null;
            }
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("  [OK] Credentials encrypted & saved for " + user + ".");
            Console.ResetColor();
            Console.WriteLine();
            return LoadDpapiCreds(CredsPath);
        }

        private static bool EnsureWlanHandle()
        {
            lock (WlanLock)
            {
                if (_wlanHandle != IntPtr.Zero) return true;
                uint negotiated;
                IntPtr h;
                if (NativeMethods.WlanOpenHandle(2, IntPtr.Zero, out negotiated, out h) == 0 && h != IntPtr.Zero)
                {
                    _wlanHandle = h;
                    return true;
                }
                return false;
            }
        }

        public static void CloseWlanHandle()
        {
            lock (WlanLock)
            {
                if (_wlanHandle != IntPtr.Zero)
                {
                    try { NativeMethods.WlanCloseHandle(_wlanHandle, IntPtr.Zero); } catch { }
                    _wlanHandle = IntPtr.Zero;
                }
            }
        }

        private static string StateToName(int state)
        {
            switch (state)
            {
                case NativeMethods.WLAN_STATE_CONNECTED: return "connected";
                case NativeMethods.WLAN_STATE_DISCONNECTED: return "disconnected";
                case NativeMethods.WLAN_STATE_ASSOCIATING: return "associating";
                case NativeMethods.WLAN_STATE_DISCOVERING: return "discovering";
                case NativeMethods.WLAN_STATE_AUTHENTICATING: return "authenticating";
                case NativeMethods.WLAN_STATE_NOT_READY: return "not_ready";
                default: return "state_" + state;
            }
        }

        private static string SsidToString(NativeMethods.DOT11_SSID ssid)
        {
            if (ssid.ucSSID == null || ssid.uSSIDLength == 0) return "";
            int len = (int)Math.Min(ssid.uSSIDLength, 32u);
            return Encoding.UTF8.GetString(ssid.ucSSID, 0, len);
        }

        public static WlanInfo GetWlanInfo()
        {
            WlanInfo info = new WlanInfo();
            lock (WlanLock)
            {
                if (!EnsureWlanHandle()) return info;
                IntPtr listPtr = IntPtr.Zero;
                try
                {
                    if (NativeMethods.WlanEnumInterfaces(_wlanHandle, IntPtr.Zero, out listPtr) != 0 || listPtr == IntPtr.Zero)
                        return info;
                    int count = Marshal.ReadInt32(listPtr, 0);
                    if (count <= 0) return info;

                    IntPtr itemPtr = IntPtr.Add(listPtr, 8);
                    NativeMethods.WLAN_INTERFACE_INFO iface = (NativeMethods.WLAN_INTERFACE_INFO)Marshal.PtrToStructure(
                        itemPtr, typeof(NativeMethods.WLAN_INTERFACE_INFO));

                    info.Present = true;
                    info.InterfaceGuid = iface.InterfaceGuid;
                    info.State = iface.isState;
                    info.StateName = StateToName(iface.isState);

                    // Check software/hardware Wi-Fi radio state (opCode 4 = WLAN_RADIO_STATE)
                    // Layout: uint dwNumberOfPhys + N * (uint phyIndex, int swState, int hwState)
                    {
                        uint rSize, rType;
                        IntPtr rPtr = IntPtr.Zero;
                        try
                        {
                            Guid g = iface.InterfaceGuid;
                            if (NativeMethods.WlanQueryInterface(
                                _wlanHandle, ref g, NativeMethods.WLAN_INTF_OPCODE_RADIO_STATE,
                                IntPtr.Zero, out rSize, out rPtr, out rType) == 0 && rPtr != IntPtr.Zero && rSize >= 16)
                            {
                                uint numPhys = (uint)Marshal.ReadInt32(rPtr, 0);
                                if (numPhys > 0)
                                {
                                    bool anyOn = false;
                                    int maxPhys = (int)Math.Min(numPhys, 64u);
                                    for (int pi = 0; pi < maxPhys; pi++)
                                    {
                                        int off = 4 + pi * 12;
                                        if (off + 12 > rSize) break;
                                        int sw = Marshal.ReadInt32(rPtr, off + 4);
                                        int hw = Marshal.ReadInt32(rPtr, off + 8);
                                        if (sw == NativeMethods.DOT11_RADIO_STATE_ON && hw == NativeMethods.DOT11_RADIO_STATE_ON)
                                        {
                                            anyOn = true;
                                            break;
                                        }
                                    }
                                    info.RadioOff = !anyOn;
                                }
                            }
                        }
                        finally
                        {
                            if (rPtr != IntPtr.Zero) NativeMethods.WlanFreeMemory(rPtr);
                        }
                    }

                    if (iface.isState == NativeMethods.WLAN_STATE_CONNECTED)
                    {
                        uint dataSize, valType;
                        IntPtr attrPtr = IntPtr.Zero;
                        try
                        {
                            Guid g = iface.InterfaceGuid;
                            if (NativeMethods.WlanQueryInterface(
                                _wlanHandle, ref g, NativeMethods.WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                                IntPtr.Zero, out dataSize, out attrPtr, out valType) == 0 && attrPtr != IntPtr.Zero)
                            {
                                NativeMethods.WLAN_CONNECTION_ATTRIBUTES conn = (NativeMethods.WLAN_CONNECTION_ATTRIBUTES)Marshal.PtrToStructure(
                                    attrPtr, typeof(NativeMethods.WLAN_CONNECTION_ATTRIBUTES));
                                info.Ssid = SsidToString(conn.wlanAssociationAttributes.dot11Ssid);
                                info.Signal = (int)conn.wlanAssociationAttributes.wlanSignalQuality;
                            }
                        }
                        finally
                        {
                            if (attrPtr != IntPtr.Zero) NativeMethods.WlanFreeMemory(attrPtr);
                        }

                        IntPtr chPtr = IntPtr.Zero;
                        try
                        {
                            Guid g = iface.InterfaceGuid;
                            if (NativeMethods.WlanQueryInterface(
                                _wlanHandle, ref g, NativeMethods.WLAN_INTF_OPCODE_CHANNEL_NUMBER,
                                IntPtr.Zero, out dataSize, out chPtr, out valType) == 0 && chPtr != IntPtr.Zero)
                            {
                                int ch = Marshal.ReadInt32(chPtr);
                                info.Band = (ch >= 1 && ch <= 14) ? "2.4 GHz" : ((ch >= 32 && ch <= 177) ? "5 GHz" : (ch > 177 ? "6 GHz" : ""));
                            }
                        }
                        finally
                        {
                            if (chPtr != IntPtr.Zero) NativeMethods.WlanFreeMemory(chPtr);
                        }
                    }
                }
                catch
                {
                    // Reset handle if WlanSvc restarted
                    CloseWlanHandle();
                }
                finally
                {
                    if (listPtr != IntPtr.Zero) NativeMethods.WlanFreeMemory(listPtr);
                }
            }
            return info;
        }

        public static bool IsSsidVisible(Guid ifaceGuid, string targetSsid)
        {
            if (ifaceGuid == Guid.Empty) return false;
            lock (WlanLock)
            {
                if (!EnsureWlanHandle()) return false;
                IntPtr listPtr = IntPtr.Zero;
                try
                {
                    if (NativeMethods.WlanGetAvailableNetworkList(_wlanHandle, ref ifaceGuid, 0, IntPtr.Zero, out listPtr) != 0 || listPtr == IntPtr.Zero)
                        return false;
                    int count = Marshal.ReadInt32(listPtr, 0);
                    int itemSize = Marshal.SizeOf(typeof(NativeMethods.WLAN_AVAILABLE_NETWORK));
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr p = IntPtr.Add(listPtr, 8 + i * itemSize);
                        NativeMethods.WLAN_AVAILABLE_NETWORK net = (NativeMethods.WLAN_AVAILABLE_NETWORK)Marshal.PtrToStructure(
                            p, typeof(NativeMethods.WLAN_AVAILABLE_NETWORK));
                        if (string.Equals(SsidToString(net.dot11Ssid), targetSsid, StringComparison.Ordinal))
                            return true;
                    }
                }
                catch { }
                finally
                {
                    if (listPtr != IntPtr.Zero) NativeMethods.WlanFreeMemory(listPtr);
                }
            }
            return false;
        }

        public static void RequestWlanScan(Guid ifaceGuid)
        {
            if (ifaceGuid == Guid.Empty) return;
            lock (WlanLock)
            {
                if (!EnsureWlanHandle()) return;
                try { NativeMethods.WlanScan(_wlanHandle, ref ifaceGuid, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero); }
                catch { }
            }
        }

        public static bool WlanProfileExists(Guid ifaceGuid, string profileName)
        {
            if (ifaceGuid == Guid.Empty) return false;
            lock (WlanLock)
            {
                if (!EnsureWlanHandle()) return false;
                IntPtr xmlPtr = IntPtr.Zero;
                try
                {
                    uint flags = 0;
                    uint access;
                    uint rc = NativeMethods.WlanGetProfile(_wlanHandle, ref ifaceGuid, profileName, IntPtr.Zero, out xmlPtr, ref flags, out access);
                    return rc == 0;
                }
                catch { return false; }
                finally
                {
                    if (xmlPtr != IntPtr.Zero) NativeMethods.WlanFreeMemory(xmlPtr);
                }
            }
        }

        public static bool ConnectWlanProfile(Guid ifaceGuid, string profileName)
        {
            if (ifaceGuid != Guid.Empty)
            {
                lock (WlanLock)
                {
                    if (EnsureWlanHandle())
                    {
                        NativeMethods.WLAN_CONNECTION_PARAMETERS cp = new NativeMethods.WLAN_CONNECTION_PARAMETERS();
                        cp.wlanConnectionMode = 0; // wlan_connection_mode_profile
                        cp.strProfile = profileName;
                        cp.pDot11Ssid = IntPtr.Zero;
                        cp.pDesiredBssidList = IntPtr.Zero;
                        cp.dot11BssType = 1; // infrastructure
                        cp.dwFlags = 0;
                        uint rc = NativeMethods.WlanConnect(_wlanHandle, ref ifaceGuid, ref cp, IntPtr.Zero);
                        if (rc == 0) return true;
                    }
                }
            }
            // Rare fallback to netsh.exe only if WlanConnect returned non-zero
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo("netsh", "wlan connect name=\"" + profileName + "\" interface=\"" + InterfaceName + "\"");
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                using (Process p = Process.Start(psi))
                {
                    if (p != null) { p.WaitForExit(5000); return p.ExitCode == 0; }
                }
            }
            catch { }
            return false;
        }

        public static void RenewDhcp()
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo("ipconfig", "/renew \"" + InterfaceName + "\"");
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                using (Process p = Process.Start(psi))
                {
                    if (p != null) p.WaitForExit(15000);
                }
            }
            catch { }
        }

        // Zero-leak replacement for PowerShell's leaky Get-NetIPConfiguration!
        // Matches exact InterfaceGuid first (rename-safe), falling back to adapter name.
        public static IpInfo GetIpAndGateway(string ifaceName, Guid ifaceGuid)
        {
            IpInfo res = new IpInfo();
            try
            {
                NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                string guidStr = (ifaceGuid != Guid.Empty) ? ("{" + ifaceGuid.ToString() + "}") : "";
                NetworkInterface match = null;
                for (int i = 0; i < nics.Length; i++)
                {
                    if (guidStr.Length > 0 && string.Equals(nics[i].Id, guidStr, StringComparison.OrdinalIgnoreCase))
                    {
                        match = nics[i];
                        break;
                    }
                }
                if (match == null)
                {
                    for (int i = 0; i < nics.Length; i++)
                    {
                        if (string.Equals(nics[i].Name, ifaceName, StringComparison.OrdinalIgnoreCase))
                        {
                            match = nics[i];
                            break;
                        }
                    }
                }
                if (match != null)
                {
                    IPInterfaceProperties props = match.GetIPProperties();
                    foreach (UnicastIPAddressInformation ua in props.UnicastAddresses)
                    {
                        if (ua.Address != null && ua.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            res.Ip = ua.Address.ToString();
                            break;
                        }
                    }
                    foreach (GatewayIPAddressInformation gw in props.GatewayAddresses)
                    {
                        if (gw.Address != null && gw.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            string gs = gw.Address.ToString();
                            if (gs != "0.0.0.0") { res.Gateway = gs; break; }
                        }
                    }
                }
            }
            catch { }
            return res;
        }

        public static IpInfo GetIpAndGateway(string ifaceName)
        {
            return GetIpAndGateway(ifaceName, Guid.Empty);
        }

        private static string ReadStreamCapped(Stream s)
        {
            if (s == null) return "";
            using (StreamReader sr = new StreamReader(s, Encoding.UTF8, true, 1024, false))
            {
                char[] buf = new char[1024];
                StringBuilder sb = new StringBuilder();
                int total = 0;
                int n;
                while ((n = sr.Read(buf, 0, buf.Length)) > 0 && total < MaxHttpBytes)
                {
                    int take = Math.Min(n, MaxHttpBytes - total);
                    sb.Append(buf, 0, take);
                    total += take;
                }
                return sb.ToString();
            }
        }

        public static HttpRawResult HttpGet(string url, int timeoutMs)
        {
            HttpRawResult res = new HttpRawResult();
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "GET";
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.AllowAutoRedirect = false;
                req.KeepAlive = false;
                req.Proxy = null;
                req.UserAgent = "RVCE-AlwaysOn/2.0";
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    res.Ok = true;
                    res.StatusCode = (int)resp.StatusCode;
                    res.Body = (res.StatusCode == 204) ? "" : ReadStreamCapped(resp.GetResponseStream());
                }
            }
            catch (WebException wex)
            {
                HttpWebResponse hr = wex.Response as HttpWebResponse;
                if (hr != null)
                {
                    using (hr)
                    {
                        res.Ok = true;
                        res.StatusCode = (int)hr.StatusCode;
                        res.Body = ReadStreamCapped(hr.GetResponseStream());
                    }
                }
                else
                {
                    res.Error = wex.Message;
                }
            }
            catch (Exception ex)
            {
                res.Error = ex.Message;
            }
            return res;
        }

        public static ProbeResult TestInternet()
        {
            HttpRawResult p1 = HttpGet("http://connectivitycheck.gstatic.com/generate_204", 5000);
            if (p1.Ok)
            {
                if (p1.StatusCode == 204)
                    return new ProbeResult { Status = "ONLINE", Detail = "gstatic 204 OK" };
                if (p1.StatusCode == 301 || p1.StatusCode == 302 || p1.StatusCode == 303 || p1.StatusCode == 307 || p1.StatusCode == 308 ||
                    (p1.StatusCode == 200 && p1.Body.Length > 0))
                    return new ProbeResult { Status = "CAPTIVE_PORTAL", Detail = "gstatic intercepted (HTTP " + p1.StatusCode + ")" };
            }

            HttpRawResult p2 = HttpGet("http://www.msftconnecttest.com/connecttest.txt", 5000);
            if (p2.Ok)
            {
                string trimmed = p2.Body.Trim();
                if (p2.StatusCode == 200 && string.Equals(trimmed, "Microsoft Connect Test", StringComparison.Ordinal))
                    return new ProbeResult { Status = "ONLINE", Detail = "msftconnecttest OK" };
                if (p2.StatusCode == 301 || p2.StatusCode == 302 || p2.StatusCode == 303 || p2.StatusCode == 307 || p2.StatusCode == 308 ||
                    (p2.StatusCode == 200 && !string.Equals(trimmed, "Microsoft Connect Test", StringComparison.Ordinal)))
                    return new ProbeResult { Status = "CAPTIVE_PORTAL", Detail = "msftconnecttest intercepted (HTTP " + p2.StatusCode + ")" };
            }

            string err = !string.IsNullOrEmpty(p1.Error) ? p1.Error : p2.Error;
            return new ProbeResult { Status = "OFFLINE", Detail = "Probes unreachable (" + err + ")" };
        }

        public static LiveResult SophosLive(string baseUrl, string userName)
        {
            string escapedLower = userName.Replace("'", "''").ToLowerInvariant();
            long ts = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds;
            string url = baseUrl + "/live?mode=192&username=" + Uri.EscapeDataString(escapedLower) + "&a=" + ts + "&producttype=0";
            HttpRawResult resp = HttpGet(url, 5000);
            if (!resp.Ok || resp.StatusCode != 200)
                return new LiveResult { Ok = false, Ack = "error", Message = "HTTP " + resp.StatusCode + " " + resp.Error };
            return new LiveResult
            {
                Ok = true,
                Ack = ExtractXmlTagValue(resp.Body, "ack").Trim().ToLowerInvariant(),
                Message = ExtractXmlTagValue(resp.Body, "livemessage").Trim()
            };
        }

        public static LoginResult SophosLogin(string baseUrl, CredData cred)
        {
            byte[] decBytes = null;
            byte[] payload = null;
            try
            {
                decBytes = ProtectedData.Unprotect(cred.ProtectedPassword, null, DataProtectionScope.CurrentUser);
                string plainPass = Encoding.Unicode.GetString(decBytes);
                string escapedUser = cred.UserName.Replace("'", "''");
                long ts = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds;
                string body = "mode=191&username=" + Uri.EscapeDataString(escapedUser) +
                    "&password=" + Uri.EscapeDataString(plainPass) +
                    "&a=" + ts + "&producttype=0";
                payload = Encoding.UTF8.GetBytes(body);
                plainPass = null;
                body = null;

                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(baseUrl + "/login.xml");
                req.Method = "POST";
                req.ContentType = "application/x-www-form-urlencoded";
                req.ContentLength = payload.Length;
                req.Timeout = 7000;
                req.ReadWriteTimeout = 7000;
                req.KeepAlive = false;
                req.Proxy = null;
                using (Stream rs = req.GetRequestStream())
                {
                    rs.Write(payload, 0, payload.Length);
                }
                string xml;
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    xml = ReadStreamCapped(resp.GetResponseStream());
                }
                return new LoginResult
                {
                    Ok = true,
                    Status = ExtractXmlTagValue(xml, "status").Trim().ToUpperInvariant(),
                    Message = ExtractXmlTagValue(xml, "message").Trim()
                };
            }
            catch (Exception ex)
            {
                return new LoginResult { Ok = false, Status = "ERROR", Message = ex.Message };
            }
            finally
            {
                if (decBytes != null) Array.Clear(decBytes, 0, decBytes.Length);
                if (payload != null) Array.Clear(payload, 0, payload.Length);
            }
        }

        private static void OpenEdgeFallback(string baseUrl)
        {
            string p1 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Microsoft\Edge\Application\msedge.exe");
            string p2 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Microsoft\Edge\Application\msedge.exe");
            string edge = File.Exists(p1) ? p1 : (File.Exists(p2) ? p2 : null);
            if (edge != null)
            {
                try
                {
                    using (Process.Start(edge, baseUrl + "/httpclient.html")) { }
                    WriteLog(LogPath, "INFO", "Opened Edge for interactive portal challenge.", ConsoleColor.Yellow, false);
                }
                catch { }
            }
        }

        private static bool SleepInterruptible(int seconds)
        {
            if (_stopRequested) return false;
            WakeEvent.Reset();
            return !WakeEvent.WaitOne(seconds * 1000) && !_stopRequested;
        }

        private static void GetPowerState(out bool onAc, out int batteryPct)
        {
            onAc = true;
            batteryPct = 100;
            NativeMethods.SYSTEM_POWER_STATUS sps;
            if (NativeMethods.GetSystemPowerStatus(out sps))
            {
                if (sps.ACLineStatus == 0) onAc = false;
                else if (sps.ACLineStatus == 1) onAc = true;
                if (sps.BatteryLifePercent <= 100) batteryPct = sps.BatteryLifePercent;
            }
        }

        private static void PrintMemoryLine(string tag)
        {
            using (Process self = Process.GetCurrentProcess())
            {
                self.Refresh();
                double wsMb = self.WorkingSet64 / 1048576.0;
                double privMb = self.PrivateMemorySize64 / 1048576.0;
                double gcMb = GC.GetTotalMemory(false) / 1048576.0;
                Console.WriteLine(string.Format(
                    "{0} | WS={1:F1}MB | Private={2:F1}MB | Managed={3:F1}MB | Handles={4} | CPU={5:F2}s",
                    tag, wsMb, privMb, gcMb, self.HandleCount, self.TotalProcessorTime.TotalSeconds));
            }
        }

        public static int Main(string[] args)
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            ServicePointManager.DefaultConnectionLimit = 2;
            ServicePointManager.MaxServicePointIdleTime = 5000;
            ServicePointManager.Expect100Continue = false;

            bool isSelfTest = false;
            bool isStatus = false;
            bool forceReset = false;
            int soakCount = 0;

            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (a.Equals("--selftest", StringComparison.OrdinalIgnoreCase)) isSelfTest = true;
                else if (a.Equals("--status", StringComparison.OrdinalIgnoreCase)) isStatus = true;
                else if (a.Equals("--reset-creds", StringComparison.OrdinalIgnoreCase)) forceReset = true;
                else if (a.Equals("--soak", StringComparison.OrdinalIgnoreCase))
                {
                    soakCount = 200;
                    if (i + 1 < args.Length)
                    {
                        int parsed;
                        if (int.TryParse(args[i + 1], out parsed) && parsed > 0) { soakCount = parsed; i++; }
                    }
                }
            }

            if (soakCount > 0)
            {
                // Warm up once, then measure memory & handle stability across N rapid iterations
                WlanInfo w0 = GetWlanInfo();
                IpInfo ip0 = GetIpAndGateway(InterfaceName);
                IsSsidVisible(w0.InterfaceGuid, TargetSsid);
                ExtractXmlTagValue("<liverequestresponse><ack><![CDATA[live_off]]></ack></liverequestresponse>", "ack");
                GC.Collect();
                GC.WaitForPendingFinalizers();
                GC.Collect();
                PrintMemoryLine("SOAK_START (after warmup)");
                for (int k = 1; k <= soakCount; k++)
                {
                    WlanInfo w = GetWlanInfo();
                    IpInfo ip = GetIpAndGateway(InterfaceName);
                    bool vis = IsSsidVisible(w.InterfaceGuid, TargetSsid);
                    string ack = ExtractXmlTagValue("<?xml version='1.0'?><liverequestresponse><ack><![CDATA[live_off]]></ack></liverequestresponse>", "ack");
                    if (ack != "live_off" || (w.Present && w.State == 1 && ip.Ip == "" && vis == false))
                    {
                        // keep variables alive for optimizer
                        Console.Write("");
                    }
                    if (k == soakCount / 2)
                    {
                        GC.Collect();
                        GC.WaitForPendingFinalizers();
                        GC.Collect();
                        PrintMemoryLine("SOAK_MID   (" + k + "/" + soakCount + ")");
                    }
                }
                CloseWlanHandle();
                GC.Collect();
                GC.WaitForPendingFinalizers();
                GC.Collect();
                PrintMemoryLine("SOAK_END   (" + soakCount + "/" + soakCount + ")");
                return 0;
            }

            if (isSelfTest || isStatus)
            {
                bool qe = NativeMethods.DisableQuickEdit();
                uint prev = NativeMethods.SetThreadExecutionState(NativeMethods.ES_CONTINUOUS | NativeMethods.ES_SYSTEM_REQUIRED);
                bool ka = (prev != 0);
                NativeMethods.SetThreadExecutionState(NativeMethods.ES_CONTINUOUS);

                bool onAc; int pct;
                GetPowerState(out onAc, out pct);
                WlanInfo wlan = GetWlanInfo();
                IpInfo ipInfo = GetIpAndGateway(InterfaceName);
                ProbeResult probe = TestInternet();
                LiveResult live = SophosLive(PortalBaseUrl, "__probe_check__");
                bool profOk = WlanProfileExists(wlan.InterfaceGuid, TargetSsid);
                bool vis = (wlan.Ssid == TargetSsid) || IsSsidVisible(wlan.InterfaceGuid, TargetSsid);
                bool credOk = File.Exists(CredsPath);
                CloseWlanHandle();

                Console.WriteLine("SELFTEST | Engine=NativeCSharp-v2.0.1 | QuickEditDisabled=" + qe + " | KeepAwakeAPI=" + ka + " | RadioOff=" + wlan.RadioOff + " | WlanProfileRVCE=" + profOk + " | RvceVisible=" + vis);
                Console.WriteLine("NETWORK  | State=" + wlan.StateName + " | SSID=" + wlan.Ssid + " | Signal=" + wlan.Signal + "% | Band=" + wlan.Band + " | IP=" + ipInfo.Ip + " | GW=" + ipInfo.Gateway);
                Console.WriteLine("PROBES   | Internet=" + probe.Status + " (" + probe.Detail + ") | SophosLiveAck=" + live.Ack + " | DpapiCredsSaved=" + credOk + " | Power=" + (onAc ? "AC" : "BAT") + "(" + pct + "%)");
                PrintMemoryLine("MEMORY  ");
                return 0;
            }

            bool createdNew;
            using (Mutex mutex = new Mutex(false, @"Local\RVCE_AlwaysOn_Bat_Mutex", out createdNew))
            {
                bool hasHandle = false;
                try
                {
                    try { hasHandle = mutex.WaitOne(0, false); }
                    catch (AbandonedMutexException) { hasHandle = true; }
                    if (!hasHandle)
                    {
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine("\n  [!] RVCE Always-On Guard is already running in another black window!");
                        Console.ForegroundColor = ConsoleColor.Gray;
                        Console.WriteLine("  Close that window first if you want to restart.");
                        Console.ResetColor();
                        return 0;
                    }

                    _ctrlHandler = delegate(int ctrlType)
                    {
                        _stopRequested = true;
                        WakeEvent.Set();
                        SetKeepAwake(false);
                        return false; // allow default shutdown after cleanup
                    };
                    NativeMethods.SetConsoleCtrlHandler(_ctrlHandler, true);

                    bool qeDisabled = NativeMethods.DisableQuickEdit();
                    bool onAcInit; int pctInit;
                    GetPowerState(out onAcInit, out pctInit);
                    bool shouldAwake = onAcInit || pctInit >= 20;
                    SetKeepAwake(shouldAwake);

                    // Wake immediately on Wi-Fi disconnect / IP changes (0% CPU while sleeping!)
                    _netAvailHandler = delegate(object s, NetworkAvailabilityEventArgs e) { WakeEvent.Set(); };
                    _netAddrHandler = delegate(object s, EventArgs e) { WakeEvent.Set(); };
                    NetworkChange.NetworkAvailabilityChanged += _netAvailHandler;
                    NetworkChange.NetworkAddressChanged += _netAddrHandler;

                    Console.Clear();
                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.WriteLine("============================================================================");
                    Console.WriteLine("     RVCE ALWAYS-ON GUARD v2.0  [NATIVE LOW-RAM / LOW-BATTERY ENGINE]       ");
                    Console.WriteLine("============================================================================");
                    Console.ResetColor();
                    Console.WriteLine("  Target Wi-Fi   : " + TargetSsid + " (" + InterfaceName + ")  |  Portal: " + PortalBaseUrl);
                    Console.WriteLine("  Power / Awake  : " + (onAcInit ? "AC" : "Battery " + pctInit + "%") + " | Keep-Awake=" + shouldAwake + " (screen can still sleep)");
                    Console.WriteLine("  QuickEdit Lock : " + qeDisabled + " | WLAN API=Native (0 netsh polling spawns)");
                    Console.WriteLine("  Log File       : " + LogPath);
                    Console.ForegroundColor = ConsoleColor.DarkGray;
                    Console.WriteLine("----------------------------------------------------------------------------");
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine("  >> CLOSE THIS WINDOW (X or Ctrl+C) ANYTIME TO RETURN TO NORMAL WI-FI <<   ");
                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.WriteLine("============================================================================");
                    Console.ResetColor();
                    Console.WriteLine();

                    CredData cred = forceReset ? null : LoadDpapiCreds(CredsPath);
                    if (cred != null)
                    {
                        Console.ForegroundColor = ConsoleColor.Cyan;
                        Console.WriteLine("  Saved DPAPI credentials found for: " + cred.UserName);
                        Console.ForegroundColor = ConsoleColor.DarkGray;
                        Console.WriteLine("  Press [R] within 4 seconds to change username/password, or wait to start...");
                        Console.ResetColor();
                        DateTime deadline = DateTime.UtcNow.AddSeconds(4);
                        while (DateTime.UtcNow < deadline && !_stopRequested)
                        {
                            try
                            {
                                if (Console.KeyAvailable)
                                {
                                    ConsoleKeyInfo k = Console.ReadKey(true);
                                    if (k.Key == ConsoleKey.R)
                                        cred = SaveDpapiCredsInteractive();
                                    break;
                                }
                            }
                            catch { break; }
                            Thread.Sleep(150);
                        }
                    }
                    else
                    {
                        cred = SaveDpapiCredsInteractive();
                    }

                    if (_stopRequested) return 0;

                    WriteLog(LogPath, "INFO", "Guard v2.0.1 STARTED for '" + cred.UserName + "' -> " + TargetSsid + " (native wlanapi, constant memory).", ConsoleColor.Green, false);

                    DateTime lastProbeAt = DateTime.MinValue;
                    DateTime lastLiveAt = DateTime.MinValue;
                    DateTime lastDhcpAt = DateTime.MinValue;
                    DateTime lastEdgeAt = DateTime.MinValue;
                    DateTime lastHeartbeatAt = DateTime.MinValue;
                    DateTime lastScanAt = DateTime.MinValue;
                    DateTime lastWarnAt = DateTime.MinValue;
                    string lastWarnKey = "";
                    DateTime nextRetryAt = DateTime.MinValue;
                    DateTime startTime = DateTime.Now;
                    bool prevOnAc = onAcInit;
                    string lastProbeStatus = "INIT";
                    string lastProbeDetail = "";
                    string lastLiveAck = "";
                    int consecutiveL1 = 0;
                    int consecutiveAuth = 0;
                    int reconnectCount = 0;
                    bool authLockedOut = false;
                    bool forceProbeNow = true;

                    Action<string, string, string, ConsoleColor> logThrottled = delegate(string key, string level, string msg, ConsoleColor col)
                    {
                        DateTime nowT = DateTime.UtcNow;
                        int repeatSec = prevOnAc ? 120 : 300;
                        if (key != lastWarnKey || (nowT - lastWarnAt).TotalSeconds >= repeatSec)
                        {
                            WriteLog(LogPath, level, msg, col, false);
                            lastWarnKey = key;
                            lastWarnAt = nowT;
                        }
                    };

                    while (!_stopRequested)
                    {
                        DateTime now = DateTime.UtcNow;
                        bool onAc; int batPct;
                        GetPowerState(out onAc, out batPct);

                        int tickSec = onAc ? 15 : 30;
                        int probeEverySec = onAc ? 45 : 90;
                        int liveEverySec = onAc ? 120 : 150;
                        int heartbeatEverySec = onAc ? 120 : 300;

                        if (onAc != prevOnAc)
                        {
                            prevOnAc = onAc;
                            WriteLog(LogPath, "INFO", onAc
                                ? "Power changed: AC connected (15s Wi-Fi / 45s probe / 120s live)."
                                : "Power changed: BATTERY " + batPct + "% (low-power: 30s Wi-Fi / 90s probe / 150s live).",
                                ConsoleColor.Cyan, false);
                        }

                        // Protect laptop from draining to 0% if left unplugged by accident
                        if (!onAc && batPct <= 15 && _keepAwakeOn)
                        {
                            SetKeepAwake(false);
                            WriteLog(LogPath, "WARN", "Battery low (" + batPct + "% on DC): released Keep-Awake so Windows can sleep safely.", ConsoleColor.Yellow, false);
                        }
                        else if ((onAc || batPct >= 20) && !_keepAwakeOn)
                        {
                            SetKeepAwake(true);
                        }

                        WlanInfo wlan = GetWlanInfo();
                        if (!wlan.Present)
                        {
                            SetTitle("[RVCE NO-WIFI] No wireless adapter | Close = Normal");
                            logThrottled("NO_WIFI", "WARN", "No wireless interface detected (adapter disabled).", ConsoleColor.Yellow);
                            SleepInterruptible(tickSec);
                            continue;
                        }

                        if (wlan.RadioOff)
                        {
                            SetTitle("[RVCE RADIO OFF] Wi-Fi switch is OFF | Close = Normal");
                            logThrottled("RADIO_OFF", "WARN", "Wi-Fi radio is OFF (or Airplane mode). Waiting for you to turn it back ON...", ConsoleColor.Yellow);
                            SleepInterruptible(tickSec);
                            continue;
                        }

                        if (wlan.State == NativeMethods.WLAN_STATE_ASSOCIATING ||
                            wlan.State == NativeMethods.WLAN_STATE_AUTHENTICATING ||
                            wlan.State == NativeMethods.WLAN_STATE_DISCOVERING)
                        {
                            WriteLog(LogPath, "INFO", "Wi-Fi handshake in progress (" + wlan.StateName + "). Waiting...", ConsoleColor.Cyan, false);
                            for (int w = 0; w < 5 && !_stopRequested; w++)
                            {
                                Thread.Sleep(2000);
                                wlan = GetWlanInfo();
                                if (wlan.State == NativeMethods.WLAN_STATE_CONNECTED) break;
                            }
                        }

                        bool needConnect = false;
                        if (wlan.State != NativeMethods.WLAN_STATE_CONNECTED)
                        {
                            needConnect = true;
                            logThrottled("L1_DISC", "WARN", "Wi-Fi disconnected (state=" + wlan.StateName + "). Connecting to '" + TargetSsid + "'...", ConsoleColor.Yellow);
                            if ((now - lastScanAt).TotalSeconds >= 90)
                            {
                                RequestWlanScan(wlan.InterfaceGuid);
                                lastScanAt = now;
                            }
                        }
                        else if (!string.Equals(wlan.Ssid, TargetSsid, StringComparison.Ordinal))
                        {
                            if (IsSsidVisible(wlan.InterfaceGuid, TargetSsid))
                            {
                                needConnect = true;
                                logThrottled("L1_SWITCH", "WARN", "On '" + wlan.Ssid + "' while '" + TargetSsid + "' is visible. Switching...", ConsoleColor.Yellow);
                            }
                            else
                            {
                                if ((now - lastScanAt).TotalSeconds >= 90)
                                {
                                    RequestWlanScan(wlan.InterfaceGuid);
                                    lastScanAt = now;
                                }
                                SetTitle("[RVCE SEARCHING] On '" + wlan.Ssid + "' | Close = Normal");
                                logThrottled("SEARCHING_" + wlan.Ssid, "INFO", "On '" + wlan.Ssid + "'; '" + TargetSsid + "' not in range yet. Retrying in " + tickSec + "s...", ConsoleColor.DarkYellow);
                                SleepInterruptible(tickSec);
                                continue;
                            }
                        }

                        if (needConnect)
                        {
                            SetTitle("[RVCE CONNECTING...] " + TargetSsid + " | Close = Normal");
                            ConnectWlanProfile(wlan.InterfaceGuid, TargetSsid);
                            bool connected = false;
                            for (int i = 0; i < 6 && !_stopRequested; i++)
                            {
                                Thread.Sleep(2000);
                                wlan = GetWlanInfo();
                                if (wlan.State == NativeMethods.WLAN_STATE_CONNECTED &&
                                    string.Equals(wlan.Ssid, TargetSsid, StringComparison.Ordinal))
                                {
                                    connected = true;
                                    break;
                                }
                            }
                            if (connected)
                            {
                                consecutiveL1 = 0;
                                lastWarnKey = "";
                                forceProbeNow = true;
                                try { NativeMethods.DnsFlushResolverCache(); } catch { }
                                WriteLog(LogPath, "INFO", "Layer 1 CONNECTED to '" + TargetSsid + "' (" + wlan.Signal + "% " + wlan.Band + "). DNS flushed.", ConsoleColor.Green, false);
                            }
                            else
                            {
                                consecutiveL1++;
                                logThrottled("L1_FAIL", "WARN", "Layer 1 connect failed (attempt #" + consecutiveL1 + "). Retrying in " + tickSec + "s.", ConsoleColor.Yellow);
                                if (consecutiveL1 == 4)
                                    WriteLog(LogPath, "WARN", "Tip: If 802.1X cache expired, click 'RVCE' once in Windows Wi-Fi tray.", ConsoleColor.DarkYellow, false);
                                SetTitle("[RVCE RETRY L1 #" + consecutiveL1 + "] Waiting | Close = Normal");
                                SleepInterruptible(tickSec);
                                continue;
                            }
                        }
                        else
                        {
                            consecutiveL1 = 0;
                        }

                        // Layer 1.5: Zero-leak IPv4 / Gateway check via exact InterfaceGuid
                        IpInfo ipInfo = GetIpAndGateway(InterfaceName, wlan.InterfaceGuid);
                        if (string.IsNullOrEmpty(ipInfo.Ip) || ipInfo.Ip.StartsWith("169.254.") || string.IsNullOrEmpty(ipInfo.Gateway))
                        {
                            for (int d = 0; d < 4 && !_stopRequested; d++)
                            {
                                Thread.Sleep(2000);
                                ipInfo = GetIpAndGateway(InterfaceName, wlan.InterfaceGuid);
                                if (!string.IsNullOrEmpty(ipInfo.Ip) && !ipInfo.Ip.StartsWith("169.254.") && !string.IsNullOrEmpty(ipInfo.Gateway))
                                    break;
                            }
                        }
                        if (string.IsNullOrEmpty(ipInfo.Ip) || ipInfo.Ip.StartsWith("169.254.") || string.IsNullOrEmpty(ipInfo.Gateway))
                        {
                            logThrottled("DHCP_WAIT", "WARN", "Waiting for valid DHCP IP/GW (ip=" + ipInfo.Ip + ", gw=" + ipInfo.Gateway + ").", ConsoleColor.Yellow);
                            if ((now - lastDhcpAt).TotalSeconds >= 180)
                            {
                                RenewDhcp();
                                lastDhcpAt = now;
                                ipInfo = GetIpAndGateway(InterfaceName, wlan.InterfaceGuid);
                                WriteLog(LogPath, "INFO", "DHCP renew done (ip=" + ipInfo.Ip + ", gw=" + ipInfo.Gateway + ").", ConsoleColor.Cyan, false);
                            }
                            forceProbeNow = true;
                        }

                        // Layer 2a: Internet Probe
                        if (forceProbeNow || (now - lastProbeAt).TotalSeconds >= probeEverySec)
                        {
                            ProbeResult probe = TestInternet();
                            string prev = lastProbeStatus;
                            lastProbeStatus = probe.Status;
                            lastProbeDetail = probe.Detail;
                            lastProbeAt = now;
                            if (prev != "INIT" && prev != lastProbeStatus)
                            {
                                WriteLog(LogPath, "INFO", "Internet state changed: " + prev + " -> " + lastProbeStatus + " (" + lastProbeDetail + ")",
                                    lastProbeStatus == "ONLINE" ? ConsoleColor.Green : ConsoleColor.Yellow, false);
                            }
                        }

                        // Layer 2b: Sophos /live
                        if (forceProbeNow || (now - lastLiveAt).TotalSeconds >= liveEverySec || lastProbeStatus == "CAPTIVE_PORTAL")
                        {
                            LiveResult lr = SophosLive(PortalBaseUrl, cred.UserName);
                            lastLiveAck = lr.Ack;
                            lastLiveAt = now;
                        }
                        forceProbeNow = false;

                        bool needsLogin = (lastProbeStatus == "CAPTIVE_PORTAL" || lastLiveAck == "nack" || lastLiveAck == "login_again");
                        if (needsLogin)
                        {
                            if (authLockedOut)
                            {
                                SetTitle("[RVCE AUTH ERROR] Press R | Close = Normal");
                                try
                                {
                                    if (Console.KeyAvailable && Console.ReadKey(true).Key == ConsoleKey.R)
                                    {
                                        cred = SaveDpapiCredsInteractive();
                                        authLockedOut = false;
                                        consecutiveAuth = 0;
                                        nextRetryAt = DateTime.MinValue;
                                        forceProbeNow = true;
                                        continue;
                                    }
                                }
                                catch { }
                                SleepInterruptible(5);
                                continue;
                            }

                            if (now >= nextRetryAt)
                            {
                                SetTitle("[RVCE AUTH...] Logging into Sophos | Close = Normal");
                                WriteLog(LogPath, "INFO", "Re-authenticating Sophos (" + lastProbeStatus + " / live=" + lastLiveAck + ")...", ConsoleColor.Cyan, false);
                                LoginResult loginRes = SophosLogin(PortalBaseUrl, cred);
                                if (loginRes.Status == "LIVE")
                                {
                                    Thread.Sleep(1000);
                                    ProbeResult verify = TestInternet();
                                    lastProbeStatus = verify.Status;
                                    lastProbeDetail = verify.Detail;
                                    lastProbeAt = DateTime.UtcNow;
                                    lastLiveAck = "";         // Bug fix: clear stale nack/login_again to avoid duplicate login 15s later!
                                    lastLiveAt = DateTime.UtcNow;
                                    lastWarnKey = "";
                                    consecutiveAuth = 0;
                                    nextRetryAt = DateTime.MinValue;
                                    reconnectCount++;
                                    WriteLog(LogPath, "INFO", "RECONNECTED #" + reconnectCount + "! Sophos LIVE (" + loginRes.Message + ") | Internet=" + verify.Status, ConsoleColor.Green, false);
                                }
                                else if (loginRes.Status == "CHALLENGE")
                                {
                                    nextRetryAt = now.AddSeconds(120);
                                    WriteLog(LogPath, "WARN", "Sophos requested interactive challenge: " + loginRes.Message, ConsoleColor.Yellow, false);
                                    if ((now - lastEdgeAt).TotalMinutes >= 5)
                                    {
                                        OpenEdgeFallback(PortalBaseUrl);
                                        lastEdgeAt = now;
                                    }
                                }
                                else
                                {
                                    string kind = ClassifyAuthMessage(loginRes.Message);
                                    if (kind == "permanent")
                                    {
                                        authLockedOut = true;
                                        consecutiveAuth = 0;
                                        try { Console.Beep(600, 300); } catch { }
                                        WriteLog(LogPath, "ERROR", "PERMANENT AUTH ERROR: " + loginRes.Message + ". Stopped retries! Press [R] to update password.", ConsoleColor.Red, false);
                                    }
                                    else
                                    {
                                        consecutiveAuth++;
                                        int idx = Math.Min(consecutiveAuth - 1, BackoffSeconds.Length - 1);
                                        int delay = BackoffSeconds[idx];
                                        nextRetryAt = now.AddSeconds(delay);
                                        WriteLog(LogPath, "WARN", "Transient error #" + consecutiveAuth + " (" + loginRes.Message + "). Retry in " + delay + "s...", ConsoleColor.Yellow, false);
                                    }
                                }
                            }
                            else
                            {
                                int waitLeft = (int)Math.Ceiling((nextRetryAt - now).TotalSeconds);
                                SetTitle("[RVCE RETRY in " + waitLeft + "s] Backoff | Close = Normal");
                            }
                        }
                        else if (lastProbeStatus == "ONLINE")
                        {
                            consecutiveAuth = 0;
                            lastWarnKey = "";
                            nextRetryAt = DateTime.MinValue;
                            TimeSpan up = DateTime.Now - startTime;
                            string uptime = string.Format("{0}.{1:00}:{2:00}", up.Days, up.Hours, up.Minutes);
                            double privMb = 0;
                            using (Process self = Process.GetCurrentProcess()) { self.Refresh(); privMb = self.PrivateMemorySize64 / 1048576.0; }
                            SetTitle("[RVCE OK " + wlan.Signal + "% | " + privMb.ToString("F0") + "MB] Up " + uptime + " | Close = Normal");
                            if ((now - lastHeartbeatAt).TotalSeconds >= heartbeatEverySec)
                            {
                                WriteLog(LogPath, "OK", "RVCE " + wlan.Signal + "% (" + wlan.Band + ") | IP=" + ipInfo.Ip + " | " + lastProbeDetail + " | Sophos=" + lastLiveAck + " | Reconnects=" + reconnectCount + " | RAM=" + privMb.ToString("F1") + "MB | " + (onAc ? "AC" : "BAT" + batPct + "%") + " | Up=" + uptime, ConsoleColor.Green, false);
                                lastHeartbeatAt = now;
                            }
                        }
                        else
                        {
                            SetTitle("[RVCE OFFLINE] Retrying... | Close = Normal");
                            logThrottled("OFFLINE", "WARN", "On '" + TargetSsid + "' (" + wlan.Signal + "%) but internet probe OFFLINE (" + lastProbeDetail + ").", ConsoleColor.Yellow);
                        }

                        SleepInterruptible(tickSec);
                    }
                }
                finally
                {
                    if (_netAvailHandler != null) NetworkChange.NetworkAvailabilityChanged -= _netAvailHandler;
                    if (_netAddrHandler != null) NetworkChange.NetworkAddressChanged -= _netAddrHandler;
                    SetKeepAwake(false);
                    CloseWlanHandle();
                    if (hasHandle) { try { mutex.ReleaseMutex(); } catch { } }
                }
            }
            return 0;
        }
    }
}
// RVCE_CS_END
