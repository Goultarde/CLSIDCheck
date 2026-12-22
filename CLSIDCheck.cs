// CLSIDCheck.cs : csc /nologo CLSIDCheck.cs
// Teste l'activation des CLSID service-backed via CoCreateInstance(CLSCTX_LOCAL_SERVER) : demarre le
// service hote (SYSTEM) et renvoie le vrai HRESULT (desactive / acces refuse / succes), sans relayer.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32;

class CLSIDCheck {
    [DllImport("ole32.dll")] static extern int CoInitializeEx(IntPtr p, uint coInit);
    [DllImport("ole32.dll")] static extern int CoInitializeSecurity(
        IntPtr sd, int cAuth, IntPtr asAuth, IntPtr r1, uint authn, uint imp, IntPtr authList, uint cap, IntPtr r3);
    [DllImport("ole32.dll")] static extern int CoCreateInstance(
        ref Guid clsid, IntPtr outer, uint ctx, ref Guid iid, out IntPtr ppv);

    const uint CLSCTX_LOCAL_SERVER = 0x4;

    static int TryActivate(Guid clsid) {
        Guid iid = new Guid("00000000-0000-0000-C000-000000000046"); // IID_IUnknown
        IntPtr ppv;
        int hr = CoCreateInstance(ref clsid, IntPtr.Zero, CLSCTX_LOCAL_SERVER, ref iid, out ppv);
        if (ppv != IntPtr.Zero) Marshal.Release(ppv);
        return hr;
    }

    static string Verdict(int hr) {
        switch ((uint)hr) {
            case 0x80070422: return "DESACTIVE";       // ERROR_SERVICE_DISABLED
            case 0x80070005: return "ACCES REFUSE";    // E_ACCESSDENIED
            case 0x8007041D: return "DELAI SERVICE";   // le service n'a pas demarre a temps
            case 0x80040154: return "NON ENREGISTRE";  // REGDB_E_CLASSNOTREG
            default: return hr >= 0 ? "ACTIVABLE" : "ACTIVABLE*"; // service atteint (* = erreur post-activation benigne)
        }
    }

    // Candidats registre : service non desactive, en SYSTEM/NetworkService
    static IEnumerable<string> Candidates() {
        using (var root = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Classes\CLSID"))
        foreach (var c in root.GetSubKeyNames()) {
            string result = null;
            try {
                using (var ck = root.OpenSubKey(c)) {
                    var appid = ck.GetValue("AppID") as string; if (appid == null) continue;
                    using (var ak = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Classes\AppID\" + appid)) {
                        var svc = ak == null ? null : ak.GetValue("LocalService") as string; if (svc == null) continue;
                        using (var sk = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + svc)) {
                            if (sk == null) continue;
                            if ((int)(sk.GetValue("Start") ?? 4) == 4) continue;
                            var acct = (sk.GetValue("ObjectName") as string) ?? "";
                            if (acct.IndexOf("LocalSystem", StringComparison.OrdinalIgnoreCase) < 0 &&
                                acct.IndexOf("NetworkService", StringComparison.OrdinalIgnoreCase) < 0) continue;
                            result = c.Trim('{','}');
                        }
                    }
                }
            } catch { }
            if (result != null) yield return result;
        }
    }

    static void Main(string[] args) {
        // COM init obligatoire : sans CoInitializeSecurity toute activation sort REGDB_E_CLASSNOTREG.
        CoInitializeEx(IntPtr.Zero, 0);  // COINIT_MULTITHREADED
        // CONNECT / IMPERSONATE / EOAC_DYNAMIC_CLOAKING, comme KrbRelay ; cAuth=-1 => services d'auth par defaut
        int sec = CoInitializeSecurity(IntPtr.Zero, -1, IntPtr.Zero, IntPtr.Zero, 2, 3, IntPtr.Zero, 0x40, IntPtr.Zero);
        if (sec < 0) { Console.WriteLine("CoInitializeSecurity a echoue : 0x{0:X8}", (uint)sec); return; }

        var list = args.Length > 0 ? new List<string>(args) : new List<string>(Candidates());
        Console.WriteLine("CLSID                                  Verdict");
        foreach (var s in list) {
            Guid g; if (!Guid.TryParse(s, out g)) continue;
            int hr = TryActivate(g);
            string v = Verdict(hr);
            if (v.StartsWith("ACTIVABLE"))
                Console.WriteLine("[+] {0}  {1}  (niveau d'auth a confirmer au relais)", g, v);
            else
                Console.WriteLine("[-] {0}  {1} (0x{2:X8})", g, v, (uint)hr);
        }
    }
}
