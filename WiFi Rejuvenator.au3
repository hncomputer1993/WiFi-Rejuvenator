Global Const $0 = 0x00000008
Global Const $1 = 0x00000010
Global Const $2 = 0x00000020
Global Const $3 = -3
Global Const $4 = 1
Global Const $5 = 4
Global Const $6 = 64
Global Const $7 = 128
Global Const $8 = 0x00040000
Global Const $9 = $8
Global Const $a = 0x00040000
Global Const $b = 0x00000100
Global Const $c = 0x80CA0000
Global Const $d = 0x1
Global Const $e = 0x00001000
Global Const $f = 0x00002000
Global Const $g = 0x00000004
Global Const $h = 0x00008000
Global Const $i = "SeDebugPrivilege"
Global Const $j = 0x00000002
Global Enum $k = 0, $l, $m, $n
Global Const $o = 0x00000008
Global Const $p = 0x00000020
Func _3(Const $q = @error, Const $r = @extended)
Local $s = DllCall("kernel32.dll", "dword", "GetLastError")
Return SetError($q, $r, $s[0])
EndFunc
Func _c($t, $u, $v, $w, $x = 0, $y = 0)
Local $s = DllCall("advapi32.dll", "bool", "AdjustTokenPrivileges", "handle", $t, "bool", $u, "struct*", $v, "dword", $w, "struct*", $x, "struct*", $y)
If @error Then Return SetError(@error, @extended, False)
Return Not($s[0] = 0)
EndFunc
Func _i($0z = $m)
Local $s = DllCall("advapi32.dll", "bool", "ImpersonateSelf", "int", $0z)
If @error Then Return SetError(@error, @extended, False)
Return Not($s[0] = 0)
EndFunc
Func _m($10, $11)
Local $s = DllCall("advapi32.dll", "bool", "LookupPrivilegeValueW", "wstr", $10, "wstr", $11, "int64*", 0)
If @error Or Not $s[0] Then Return SetError(@error + 10, @extended, 0)
Return $s[3]
EndFunc
Func _o($12, $13 = 0, $14 = False)
Local $s
If $13 = 0 Then
$s = DllCall("kernel32.dll", "handle", "GetCurrentThread")
If @error Then Return SetError(@error + 20, @extended, 0)
$13 = $s[0]
EndIf
$s = DllCall("advapi32.dll", "bool", "OpenThreadToken", "handle", $13, "dword", $12, "bool", $14, "handle*", 0)
If @error Or Not $s[0] Then Return SetError(@error + 10, @extended, 0)
Return $s[4]
EndFunc
Func _p($12, $13 = 0, $14 = False)
Local $t = _o($12, $13, $14)
If $t = 0 Then
Local Const $15 = 1008
If _3() <> $15 Then Return SetError(20, _3(), 0)
If Not _i() Then Return SetError(@error + 10, _3(), 0)
$t = _o($12, $13, $14)
If $t = 0 Then Return SetError(@error, _3(), 0)
EndIf
Return $t
EndFunc
Func _q($t, $16, $17)
Local $18 = _m("", $16)
If $18 = 0 Then Return SetError(@error + 10, @extended, False)
Local Const $19 = "dword Count;align 4;int64 LUID;dword Attributes"
Local $1a = DllStructCreate($19)
Local $1b = DllStructGetSize($1a)
Local $x = DllStructCreate($19)
Local $1c = DllStructGetSize($x)
Local $1d = DllStructCreate("int Data")
DllStructSetData($1a, "Count", 1)
DllStructSetData($1a, "LUID", $18)
If Not _c($t, False, $1a, $1b, $x, $1d) Then Return SetError(2, @error, False)
DllStructSetData($x, "Count", 1)
DllStructSetData($x, "LUID", $18)
Local $1e = DllStructGetData($x, "Attributes")
If $17 Then
$1e = BitOR($1e, $j)
Else
$1e = BitAND($1e, BitNOT($j))
EndIf
DllStructSetData($x, "Attributes", $1e)
If Not _c($t, False, $x, $1c, $1a, $1d) Then Return SetError(3, @error, False)
Return True
EndFunc
Global Const $1f = "handle hProc;ulong_ptr Size;ptr Mem"
Func _v(ByRef $1g)
Local $1h = DllStructGetData($1g, "Mem")
Local $1i = DllStructGetData($1g, "hProc")
Local $1j = _19($1i, $1h, 0, $h)
DllCall("kernel32.dll", "bool", "CloseHandle", "handle", $1i)
If @error Then Return SetError(@error, @extended, False)
Return $1j
EndFunc
Func _12($1k, $1l, ByRef $1g)
Local $s = DllCall("user32.dll", "dword", "GetWindowThreadProcessId", "hwnd", $1k, "dword*", 0)
If @error Then Return SetError(@error + 10, @extended, 0)
Local $1m = $s[2]
If $1m = 0 Then Return SetError(1, 0, 0)
Local $12 = BitOR($0, $1, $2)
Local $1i = _1a($12, False, $1m, True)
Local $1n = BitOR($f, $e)
Local $1h = _17($1i, 0, $1l, $1n, $g)
If $1h = 0 Then Return SetError(2, 0, 0)
$1g = DllStructCreate($1f)
DllStructSetData($1g, "hProc", $1i)
DllStructSetData($1g, "Size", $1l)
DllStructSetData($1g, "Mem", $1h)
Return $1h
EndFunc
Func _14(ByRef $1g, $1o, $1p, $1l)
Local $s = DllCall("kernel32.dll", "bool", "ReadProcessMemory", "handle", DllStructGetData($1g, "hProc"), "ptr", $1o, "struct*", $1p, "ulong_ptr", $1l, "ulong_ptr*", 0)
If @error Then Return SetError(@error, @extended, False)
Return $s[0]
EndFunc
Func _15(ByRef $1g, $1o, $1p = 0, $1l = 0, $1q = "struct*")
If $1p = 0 Then $1p = DllStructGetData($1g, "Mem")
If $1l = 0 Then $1l = DllStructGetData($1g, "Size")
Local $s = DllCall("kernel32.dll", "bool", "WriteProcessMemory", "handle", DllStructGetData($1g, "hProc"), "ptr", $1p, $1q, $1o, "ulong_ptr", $1l, "ulong_ptr*", 0)
If @error Then Return SetError(@error, @extended, False)
Return $s[0]
EndFunc
Func _17($1i, $1r, $1l, $1s, $1t)
Local $s = DllCall("kernel32.dll", "ptr", "VirtualAllocEx", "handle", $1i, "ptr", $1r, "ulong_ptr", $1l, "dword", $1s, "dword", $1t)
If @error Then Return SetError(@error, @extended, 0)
Return $s[0]
EndFunc
Func _19($1i, $1r, $1l, $1u)
Local $s = DllCall("kernel32.dll", "bool", "VirtualFreeEx", "handle", $1i, "ptr", $1r, "ulong_ptr", $1l, "dword", $1u)
If @error Then Return SetError(@error, @extended, False)
Return $s[0]
EndFunc
Func _1a($12, $1v, $1w, $1x = False)
Local $s = DllCall("kernel32.dll", "handle", "OpenProcess", "dword", $12, "bool", $1v, "dword", $1w)
If @error Then Return SetError(@error, @extended, 0)
If $s[0] Then Return $s[0]
If Not $1x Then Return SetError(100, 0, 0)
Local $t = _p(BitOR($p, $o))
If @error Then Return SetError(@error + 10, @extended, 0)
_q($t, $i, True)
Local $1y = @error
Local $1z = @extended
Local $20 = 0
If Not @error Then
$s = DllCall("kernel32.dll", "handle", "OpenProcess", "dword", $12, "bool", $1v, "dword", $1w)
$1y = @error
$1z = @extended
If $s[0] Then $20 = $s[0]
_q($t, $i, False)
If @error Then
$1y = @error + 20
$1z = @extended
EndIf
Else
$1y = @error + 30
EndIf
DllCall("kernel32.dll", "bool", "CloseHandle", "handle", $t)
Return SetError($1y, $1z, $20)
EndFunc
Func _1b($1k, $21, $22 = 0, $23 = 0, $24 = 0, $25 = "wparam", $26 = "lparam", $27 = "lresult")
Local $s = DllCall("user32.dll", $27, "SendMessageW", "hwnd", $1k, "uint", $21, $25, $22, $26, $23)
If @error Then Return SetError(@error, @extended, "")
If $24 >= 0 And $24 <= 4 Then Return $s[$24]
Return $s
EndFunc
Global Const $28 = "struct;uint Mask;int Item;int SubItem;uint State;uint StateMask;ptr Text;int TextMax;int Image;lparam Param;" & "int Indent;int GroupID;uint Columns;ptr pColumns;ptr piColFmt;int iGroup;endstruct"
Global $29
Func _2z($1k, $21, $2a, ByRef $2b, $2c = 0, $2d = False, $2e = -1, $2f = False, $2g = $2e)
If $2e > 0 Then
DllStructSetData($2b, $2e, DllStructGetPtr($2c))
If $2e = $2g Then DllStructSetData($2b, $2e + 1, DllStructGetSize($2c))
EndIf
Local $20
If IsHWnd($1k) Then
If($1k = $29) Or(DllCall("user32.dll", "dword", "GetWindowThreadProcessId", "hwnd", $1k, "dword*", 0)[2] = @AutoItPID) Then
$29 = $1k
$20 = DllCall("user32.dll", "lresult", "SendMessageW", "hwnd", $1k, "uint", $21, "wparam", $2a, "struct*", $2b)[0]
Else
Local $2h = Ceiling(DllStructGetSize($2b) / 16) * 16
Local $1g, $2i
Local $2j = 0
If($2e > 0) Or($2g = 0) Then $2j = DllStructGetSize($2c)
Local $1h = _12($1k, $2h + $2j, $1g)
If $2j Then
$2i = $1h + $2h
If $2g Then
DllStructSetData($2b, $2e, $2i)
Else
$2a = $2i
EndIf
_15($1g, $2c, $2i, $2j)
EndIf
_15($1g, $2b, $1h, $2h)
$20 = DllCall("user32.dll", "lresult", "SendMessageW", "hwnd", $1k, "uint", $21, "wparam", $2a, "ptr", $1h)[0]
If $2j And $2f Then
_14($1g, $2i, $2c, $2j)
EndIf
If $2d Then _14($1g, $1h, $2b, $2h)
_v($1g)
EndIf
Else
$20 = GUICtrlSendMsg($1k, $21, $2a, DllStructGetPtr($2b))
EndIf
Return $20
EndFunc
Global Const $2k = 0x00000001
Global Const $2l = 0x0001
Global Const $2m = 0x0008
Global Const $2n = 0x0004
Global Const $2o = 0x00000020
Global Const $2p = 0x00000001
Global Const $2q = 0x1000
Global Const $2r =($2q + 31)
Global Const $2s =($2q + 45)
Global Const $2t =($2q + 115)
Global Const $2u =($2q + 66)
Global Const $2v = 0x2000 + 6
Global Const $2w =($2q + 30)
Global Const $2x =($2q + 6)
Global Const $2y =($2q + 76)
Global Const $2z = 11
Global $30[1][$2z]
Global $31, $32
Global $33 = DllStructCreate($28)
Func _jr($1k)
Return _1b(_k7($1k), 0x1200)
EndFunc
Func _k7($1k)
If IsHWnd($1k) Then
Return HWnd(_1b($1k, $2r))
Else
Return HWnd(GUICtrlSendMsg($1k, $2r, 0, 0))
EndIf
EndFunc
Func _l3($1k, $2a, $34 = 0)
Local $2c, $21
If _ln($1k) Then
$2c = $31
$21 = $2t
Else
$2c = $32
$21 = $2s
EndIf
Local $2b = $33
DllStructSetData($2c, 1, "")
DllStructSetData($2b, "Mask", $2k)
DllStructSetData($2b, "SubItem", $34)
_2z($1k, $21, $2a, $2b, $2c, False, 6, True)
Return DllStructGetData($2c, 1)
EndFunc
Func _lg($1k)
If IsHWnd($1k) Then
Return _1b($1k, $2u)
Else
Return GUICtrlSendMsg($1k, $2u, 0, 0)
EndIf
EndFunc
Func _ln($1k)
If Not IsDllStruct($31) Then
$31 = DllStructCreate("wchar Text[4096]")
$32 = DllStructCreate("char Text[4096]", DllStructGetPtr($31))
EndIf
If IsHWnd($1k) Then
Return _1b($1k, $2v) <> 0
Else
Return GUICtrlSendMsg($1k, $2v, 0, 0) <> 0
EndIf
EndFunc
Func _mm($1k, $35, $36)
If IsHWnd($1k) Then
Return _1b($1k, $2w, $35, $36)
Else
Return GUICtrlSendMsg($1k, $2w, $35, $36)
EndIf
EndFunc
Func _ne($1k, $2a, $37, $34 = 0)
Local $20
If $34 = -1 Then
Local $38 = Opt('GUIDataSeparatorChar')
Local $39 = _jr($1k)
Local $3a = StringSplit($37, $38)
If $39 > $3a[0] Then $39 = $3a[0]
For $3b = 1 To $39
$20 = _ne($1k, $2a, $3a[$3b], $3b - 1)
If Not $20 Then ExitLoop
Next
Return $20
EndIf
Local $2c, $21
If _ln($1k) Then
$2c = $31
$21 = $2y
Else
$2c = $32
$21 = $2x
EndIf
Local $2b = $33
DllStructSetData($2c, 1, $37)
DllStructSetData($2b, "Mask", $2k)
DllStructSetData($2b, "Item", $2a)
DllStructSetData($2b, "SubItem", $34)
$20 = _2z($1k, $21, 0, $2b, $2c, False, 6, False, -1)
Return $20 <> 0
EndFunc
#Au3Stripper_Ignore_Funcs=__GUICtrlListView_Sort
Func __GUICtrlListView_Sort($3c, $3d, $1k)
Local $2a, $3e, $3f, $3g
Local $2c, $21
If $30[$2a][0] Then
$2c = $31
$21 = $2t
Else
$2c = $32
$21 = $2s
EndIf
Local $2b = $33
For $3h = 1 To $30[0][0]
If $1k = $30[$3h][1] Then
$2a = $3h
ExitLoop
EndIf
Next
If $30[$2a][3] = $30[$2a][4] Then
If Not $30[$2a][7] Then
$30[$2a][5] *= -1
$30[$2a][7] = 1
EndIf
Else
$30[$2a][7] = 1
EndIf
$30[$2a][6] = $30[$2a][3]
DllStructSetData($2b, "Mask", $2k)
DllStructSetData($2b, "SubItem", $30[$2a][3])
_2z($1k, $21, $3c, $2b, $2c, False, 6, True)
$3e = DllStructGetData($2c, 1)
_2z($1k, $21, $3d, $2b, $2c, False, 6, True)
$3f = DllStructGetData($2c, 1)
If $30[$2a][8] = 1 Then
If(StringIsFloat($3e) Or StringIsInt($3e)) Then $3e = Number($3e)
If(StringIsFloat($3f) Or StringIsInt($3f)) Then $3f = Number($3f)
EndIf
If $30[$2a][8] < 2 Then
$3g = 0
If $3e < $3f Then
$3g = -1
ElseIf $3e > $3f Then
$3g = 1
EndIf
Else
$3g = DllCall('shlwapi.dll', 'int', 'StrCmpLogicalW', 'wstr', $3e, 'wstr', $3f)[0]
EndIf
$3g = $3g * $30[$2a][5]
Return $3g
EndFunc
$3i = GUICreate("WiFi Rejuvenator", 450, 480, -1, -1, BitOR($c, $8, $9), BitOR($a, $b))
GUISetFont(10, 400, 0, "Segoe UI")
$3j = GUICtrlCreateListView("Tên Dịch Vụ / Tác Vụ|Mã / IP|Trạng Thái", 10, 10, 430, 340, BitOR($2l, $2n, $2m), BitOR($2p, $2o))
GUICtrlSetBkColor($3j, 0xFFFFFF)
_mm($3j, 0, 200)
_mm($3j, 1, 100)
_mm($3j, 2, 120)
$3k = GUICtrlCreateListViewItem("WLAN AutoConfig|wlansvc|Đang tải...", $3j)
$3l = GUICtrlCreateListViewItem("Network List Service|netprofm|Đang tải...", $3j)
$3m = GUICtrlCreateListViewItem("Network Location Awareness|nlasvc|Đang tải...", $3j)
$3n = GUICtrlCreateListViewItem("DHCP Client|dhcp|Đang tải...", $3j)
$3o = GUICtrlCreateListViewItem("DNS Client|dnscache|Đang tải...", $3j)
$3p = GUICtrlCreateListViewItem("Network Connections|netman|Đang tải...", $3j)
GUICtrlCreateListViewItem("--- CÁC TÁC VỤ SỬA LỖI ---||", $3j)
GUICtrlSetColor(-1, 0x888888)
$3q = GUICtrlCreateListViewItem("Reset Winsock & TCP/IP|netsh|Sẵn sàng", $3j)
$3r = GUICtrlCreateListViewItem("Renew IP Address|ipconfig|Sẵn sàng", $3j)
$3s = GUICtrlCreateListViewItem("Flush DNS Cache|ipconfig|Sẵn sàng", $3j)
$3t = GUICtrlCreateListViewItem("Factory Reset Driver (Mạnh)|netcfg|Chờ tùy chọn...", $3j)
GUICtrlSetColor(-1, 0x555555)
GUICtrlCreateListViewItem("--- THÔNG TIN KẾT NỐI ---||", $3j)
GUICtrlSetColor(-1, 0x888888)
$3u = GUICtrlCreateListViewItem("Public IP (WAN)|...|Chờ kiểm tra...", $3j)
GUICtrlSetColor(-1, 0x0000FF)
$3v = GUICtrlCreateListViewItem("Máy chủ Google|dns.google|Đang theo dõi...", $3j)
GUICtrlSetColor(-1, 0x0000FF)
$3w = GUICtrlCreateContextMenu($3j)
$3x = GUICtrlCreateMenuItem("Kiểm tra lại (Refresh)", $3w)
$3y = GUICtrlCreateMenuItem("Chạy (Start)", $3w)
$3z = GUICtrlCreateMenuItem("Dừng (Stop)", $3w)
$40 = GUICtrlCreateMenuItem("Khởi động lại (Restart)", $3w)
GUICtrlCreateMenuItem("", $3w)
$41 = GUICtrlCreateMenuItem("Copy thông tin dòng này", $3w)
$42 = GUICtrlCreateCheckbox("Kích hoạt chế độ Reset Driver (Sẽ khởi động lại máy)", 15, 360, 400, 20)
GUICtrlSetFont(-1, 10, 600, 0, "Segoe UI")
GUICtrlSetColor(-1, 0xCC0000)
$43 = GUICtrlCreateButton("TIẾN HÀNH XỬ LÝ", 10, 390, 430, 40)
GUICtrlSetFont(-1, 12, 800, 0, "Segoe UI")
$44 = GUICtrlCreateLabel("Phát triển bởi: Vi Tính Hiếu Nguyễn - Tiền Giang", 10, 440, 430, 20, $d)
GUICtrlSetColor(-1, 0x666666)
GUICtrlSetFont(-1, 9, 400, 2, "Segoe UI")
GUISetState(@SW_SHOW)
Global $45 = TimerInit()
Global $46 = 2000
_q1()
_pz()
While 1
$47 = GUIGetMsg()
If TimerDiff($45) > $46 Then
_py()
$45 = TimerInit()
EndIf
Switch $47
Case $3
Exit
Case $43
$46 = 999999
GUICtrlSetData($43, "Đang xử lý hệ thống...")
GUICtrlSetState($43, $7)
GUICtrlSetState($42, $7)
_q0()
GUICtrlSetData($43, "BẮT ĐẦU SỬA LỖI TOÀN BỘ")
GUICtrlSetState($43, $6)
GUICtrlSetState($42, $6)
$46 = 2000
$45 = TimerInit()
If BitAND(GUICtrlRead($42), $5) Then
MsgBox(64, "Hoàn tất", "Đã tối ưu hóa hệ thống mạng!", 0, $3i)
EndIf
Case $3x
_q2("Check")
Case $3y
_q2("Start")
Case $3z
_q2("Stop")
Case $40
_q2("Restart")
Case $41
_q2("Copy")
Case $44
ShellExecute("https://www.facebook.com/HieuViTinh.DongHoa.CT.TG/")
EndSwitch
WEnd
Func _py()
Local $48 = Ping("dns.google", 300)
If $48 Then
_q5($3v, "Độ trễ (Máy chủ Google)", "dns.google", $48 & " ms (Online)", 0x008000)
Else
_q5($3v, "Độ trễ (Máy chủ Google)", "dns.google", "Mất kết nối / Timeout", 0xFF0000)
EndIf
EndFunc
Func _pz()
_q5($3u, "Public IP (WAN)", "Checking...", "Đang lấy IP...", 0xFF8800)
Local $49 = BinaryToString(InetRead("http://api.ipify.org", 1))
If @error Or $49 = "" Then
_q5($3u, "Public IP (WAN)", "---", "Không có kết nối", 0xFF0000)
Else
_q5($3u, "Public IP (WAN)", $49, "Đã kết nối", 0x008000)
EndIf
EndFunc
Func _q0()
_q5($3q, "Reset Winsock & TCP/IP", "netsh", "Đang xử lý...", 0xFF8800)
RunWait(@ComSpec & " /c netsh winsock reset", "", @SW_HIDE)
RunWait(@ComSpec & " /c netsh int ip reset", "", @SW_HIDE)
_q5($3q, "Reset Winsock & TCP/IP", "netsh", "Thành công (OK)", 0x008000)
_q4($3k, "WLAN AutoConfig", "wlansvc", "Stop")
_q4($3l, "Network List Service", "netprofm", "Stop")
_q4($3m, "Network Location Awareness", "nlasvc", "Stop")
_q4($3n, "DHCP Client", "dhcp", "Stop")
_q4($3o, "DNS Client", "dnscache", "Stop")
_q4($3p, "Network Connections", "netman", "Stop")
RunWait(@ComSpec & " /c del /q /s %temp%\*", "", @SW_HIDE)
_q4($3n, "DHCP Client", "dhcp", "Start")
_q4($3o, "DNS Client", "dnscache", "Start")
_q4($3m, "Network Location Awareness", "nlasvc", "Start")
_q4($3l, "Network List Service", "netprofm", "Start")
_q4($3p, "Network Connections", "netman", "Start")
_q4($3k, "WLAN AutoConfig", "wlansvc", "Start")
_q5($3r, "Renew IP Address", "ipconfig", "Đang xin IP...", 0xFF8800)
RunWait(@ComSpec & " /c ipconfig /release", "", @SW_HIDE)
RunWait(@ComSpec & " /c ipconfig /renew", "", @SW_HIDE)
_q5($3r, "Renew IP Address", "ipconfig", "Đã cấp mới", 0x008000)
_q5($3s, "Flush DNS Cache", "ipconfig", "Đang xóa...", 0xFF8800)
RunWait(@ComSpec & " /c ipconfig /flushdns", "", @SW_HIDE)
_q5($3s, "Flush DNS Cache", "ipconfig", "Đã xóa Cache", 0x008000)
If BitAND(GUICtrlRead($42), $4) Then
_q5($3t, "Factory Reset Driver", "netcfg", "ĐANG KHÔI PHỤC...", 0xFF0000)
Local $4a = MsgBox(36 + 256, "Xác nhận Reboot", "Máy tính sẽ khởi động lại ngay lập tức." & @CRLF & "Tiếp tục?")
If $4a = 6 Then
RunWait(@ComSpec & " /c netcfg -d", "", @SW_HIDE)
_q5($3t, "Factory Reset Driver", "netcfg", "Đã xong! Reboot...", 0x008000)
Sleep(1000)
Run(@ComSpec & " /c shutdown /r /t 0", "", @SW_HIDE)
Else
_q5($3t, "Factory Reset Driver", "netcfg", "Người dùng hủy", 0x555555)
EndIf
Else
_q5($3t, "Factory Reset Driver", "netcfg", "Bỏ qua (Chưa chọn)", 0x555555)
EndIf
_q1()
_pz()
EndFunc
Func _q1()
_q3($3k, "WLAN AutoConfig", "wlansvc")
_q3($3l, "Network List Service", "netprofm")
_q3($3m, "Network Location Awareness", "nlasvc")
_q3($3n, "DHCP Client", "dhcp")
_q3($3o, "DNS Client", "dnscache")
_q3($3p, "Network Connections", "netman")
EndFunc
Func _q2($4b)
Local $2a = _lg($3j)
If $2a = -1 Then Return MsgBox(48, "Thông báo", "Vui lòng chọn một dòng trước!")
Local $11 = _l3($3j, $2a, 0)
Local $4c = _l3($3j, $2a, 1)
If StringInStr($11, "Public IP") Or StringInStr($11, "Máy chủ Google") Then
If $4b = "Check" Then
If StringInStr($11, "Public IP") Then _pz()
If StringInStr($11, "Máy chủ Google") Then _py()
Return
ElseIf $4b = "Copy" Then
ClipPut($4c)
MsgBox(64, "Copy", "Đã copy: " & $4c)
Return
Else
Return MsgBox(64, "Thông báo", "Chức năng này chỉ hiện thông tin.")
EndIf
EndIf
If $4c = "" Or StringInStr($4c, "netsh") Or StringInStr($4c, "ipconfig") Or StringInStr($4c, "netcfg") Then
Return MsgBox(64, "Thông báo", "Dòng này không hỗ trợ lệnh Stop/Start.")
EndIf
If $4b = "Copy" Then
ClipPut($11 & " (" & $4c & ")")
MsgBox(64, "Đã sao chép", "Đã copy tên dịch vụ.")
Return
EndIf
_ne($3j, $2a, "Đang xử lý...", 2)
Switch $4b
Case "Check"
Case "Stop"
RunWait(@ComSpec & " /c net stop " & $4c & " /y", "", @SW_HIDE)
_q7($4c, "STOPPED", 5)
Case "Start"
RunWait(@ComSpec & " /c sc config " & $4c & " start= auto", "", @SW_HIDE)
RunWait(@ComSpec & " /c net start " & $4c, "", @SW_HIDE)
_q7($4c, "RUNNING", 10)
Case "Restart"
RunWait(@ComSpec & " /c net stop " & $4c & " /y", "", @SW_HIDE)
_q7($4c, "STOPPED", 5)
RunWait(@ComSpec & " /c net start " & $4c, "", @SW_HIDE)
_q7($4c, "RUNNING", 10)
EndSwitch
Local $4d = _q6($4c)
If $4d = "RUNNING" Then
_ne($3j, $2a, "Đang chạy", 2)
Else
_ne($3j, $2a, "Đã dừng", 2)
EndIf
EndFunc
Func _q3($4e, $4f, $4g)
Local $4d = _q6($4g)
If $4d = "RUNNING" Then
_q5($4e, $4f, $4g, "Đang chạy", 0x008000)
Else
_q5($4e, $4f, $4g, "Đã dừng", 0xFF0000)
EndIf
EndFunc
Func _q4($4e, $4f, $4g, $4h)
If $4h = "Stop" Then
_q5($4e, $4f, $4g, "Đang dừng...", 0xFFD700)
RunWait(@ComSpec & " /c net stop " & $4g & " /y", "", @SW_HIDE)
_q7($4g, "STOPPED", 5)
If _q6($4g) <> "RUNNING" Then
_q5($4e, $4f, $4g, "Đã dừng", 0x555555)
Else
_q5($4e, $4f, $4g, "Lỗi dừng", 0xFF0000)
EndIf
ElseIf $4h = "Start" Then
_q5($4e, $4f, $4g, "Đang bật...", 0xFFD700)
RunWait(@ComSpec & " /c sc config " & $4g & " start= auto", "", @SW_HIDE)
RunWait(@ComSpec & " /c net start " & $4g, "", @SW_HIDE)
_q7($4g, "RUNNING", 10)
If _q6($4g) = "RUNNING" Then
_q5($4e, $4f, $4g, "Đang chạy", 0x008000)
Else
_q5($4e, $4f, $4g, "Lỗi bật", 0xFF0000)
EndIf
EndIf
EndFunc
Func _q5($4e, $4i, $4j, $4k, $4l)
GUICtrlSetData($4e, $4i & "|" & $4j & "|" & $4k)
GUICtrlSetColor($4e, $4l)
EndFunc
Func _q6($4m)
Local $4n = ObjGet("winmgmts:\\.\root\cimv2")
Local $4o = $4n.ExecQuery("Select State from Win32_Service Where Name='" & $4m & "'")
If IsObj($4o) Then
For $4p In $4o
Return $4p.State
Next
EndIf
Return "Unknown"
EndFunc
Func _q7($4m, $4q, $4r)
Local $4s = TimerInit()
While TimerDiff($4s) <($4r * 1000)
Local $4t = _q6($4m)
If StringUpper($4t) = StringUpper($4q) Then Return True
Sleep(500)
WEnd
Return False
EndFunc
