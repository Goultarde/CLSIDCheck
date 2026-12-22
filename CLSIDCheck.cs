// CLSIDCheck.cs : csc /nologo CLSIDCheck.cs
// Teste l'activation locale des CLSID service-backed sans relayer (declencheur KrbRelay : CoGetInstanceFromIStorage).
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32;

class CLSIDCheck {
    [StructLayout(LayoutKind.Sequential)]
    struct MULTI_QI { public IntPtr pIID; public IntPtr pItf; public int hr; }

    [DllImport("ole32.dll")] static extern int CoInitializeEx(IntPtr p, uint coInit);
    [DllImport("ole32.dll")] static extern int CoInitializeSecurity(
        IntPtr sd, int cAuth, IntPtr asAuth, IntPtr r1, uint authn, uint imp, IntPtr authList, uint cap, IntPtr r3);
    [DllImport("ole32.dll")] static extern int CreateILockBytesOnHGlobal(IntPtr h, bool del, out IntPtr lb);
    [DllImport("ole32.dll")] static extern int StgCreateDocfileOnILockBytes(IntPtr lb, uint mode, uint r, out IntPtr stg);
    [DllImport("ole32.dll")] static extern int CoGetInstanceFromIStorage(
        IntPtr info, ref Guid clsid, IntPtr outer, uint ctx, IntPtr stg, uint count, [In,Out] MULTI_QI[] res);

    const uint STGM = 0x1012;              // CREATE | READWRITE | SHARE_EXCLUSIVE
    const uint CLSCTX_LOCAL_SERVER = 0x4;

    static int TryActivate(Guid clsid) {
        IntPtr lb, stg;
        int hr = CreateILockBytesOnHGlobal(IntPtr.Zero, true, out lb);
        if (hr < 0) return hr;
        hr = StgCreateDocfileOnILockBytes(lb, STGM, 0, out stg);
        if (hr < 0) { Marshal.Release(lb); return hr; }
        IntPtr pIID = Marshal.AllocHGlobal(16);
        Marshal.Copy(new Guid("00000000-0000-0000-C000-000000000046").ToByteArray(), 0, pIID, 16);
        var qi = new MULTI_QI[1]; qi[0].pIID = pIID;
        hr = CoGetInstanceFromIStorage(IntPtr.Zero, ref clsid, IntPtr.Zero, CLSCTX_LOCAL_SERVER, stg, 1, qi);
        if (qi[0].pItf != IntPtr.Zero) Marshal.Release(qi[0].pItf);
        Marshal.FreeHGlobal(pIID); Marshal.Release(stg); Marshal.Release(lb);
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
