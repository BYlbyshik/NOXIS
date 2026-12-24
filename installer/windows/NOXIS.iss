#ifndef PayloadDir
  #error PayloadDir is required
#endif
#define AppVersion "0.11.5"
#define BuildId "20261224.1"

[Setup]
AppId={code:InstallerId}
AppName=NOXIS
AppVersion={#AppVersion}
AppVerName=NOXIS {#AppVersion}
AppPublisher=NOXIS
VersionInfoVersion=0.11.5.2
VersionInfoDescription=NOXIS Windows Installer
DefaultDirName={localappdata}\Programs\NOXIS
DefaultGroupName=NOXIS
DisableProgramGroupPage=yes
DisableWelcomePage=no
DisableDirPage=no
DisableReadyPage=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
UninstallDisplayIcon={app}\NOXIS.exe
UninstallDisplayName=NOXIS {#AppVersion}
SetupIconFile={#PayloadDir}\NOXIS.ico
OutputDir={#ReleaseDir}
OutputBaseFilename=NOXIS-{#AppVersion}-{#BuildId}-Setup
Compression=lzma2/fast
SolidCompression=yes
DiskSpanning=no
SetupLogging=yes
CloseApplications=yes
RestartApplications=no
CloseApplicationsFilter=NOXIS.exe,NOXIS.Quick.exe,NOXIS.SetupHelper.exe,NOXIS.Analyzer.exe,Analyzer.Host.exe
SetupMutex=NOXIS.Setup
WizardStyle=modern dark polar hidebevels includetitlebar
WizardSizePercent=130
WizardBackColor=#0c1020
WizardImageBackColor=#0c1020
WizardSmallImageBackColor=#0c1020
WizardImageFile={#ArtDir}\sidebar.png
WizardSmallImageFile={#ArtDir}\mark.png
WizardImageStretch=yes
WizardKeepAspectRatio=yes
ShowLanguageDialog=no
UsePreviousLanguage=no
ChangesAssociations=yes

[Languages]
Name: russian; MessagesFile: compiler:Languages\Russian.isl

[LangOptions]
DialogFontName=Segoe UI
DialogFontSize=11
WelcomeFontName=Segoe UI
WelcomeFontSize=23

[Messages]
SetupWindowTitle=NOXIS · Установка
WelcomeLabel1=Ваше пространство.%nПод Вашим контролем.
WelcomeLabel2=Файлы, Messenger и Cloud.%n%nВыполните первоначальную настройку или перенесите свои данные.%n%nВерсия {#AppVersion} · сборка {#BuildId}%nWindows x64
FinishedHeadingLabel=NOXIS готов к работе
FinishedLabelNoIcons=Установка завершена. Выбранные настройки переданы приложению.%n%nКлючи, сессии и личные файлы хранятся отдельно от программы и сохраняются при её удалении.
SelectDirLabel3=Куда установить NOXIS? Личные данные будут храниться отдельно, в профиле Windows.
SelectTasksLabel2=Выберите, как NOXIS будет работать в системе. Эти параметры можно изменить позже.
ReadyLabel1=Всё готово. Проверьте параметры и нажмите «Установить».
ButtonInstall=Установить NOXIS
ButtonNext=Продолжить
ButtonFinish=Готово
ClickNext=Нажмите «Продолжить», чтобы перейти к параметрам установки.

[Tasks]
Name: desktopicon; Description: Ярлык на рабочем столе; GroupDescription: Ярлыки:
Name: startmenu; Description: NOXIS в меню «Пуск»; GroupDescription: Ярлыки:
Name: integration; Description: Команды NOXIS в меню файлов и папок, форматы и ссылки Cloud; GroupDescription: Интеграция с Windows:
Name: background; Description: Быстрое фоновое ядро при входе в Windows — без открытия окон; GroupDescription: Быстрое открытие:

[Files]
Source: {#PayloadDir}\NOXIS.exe; DestDir: {app}; Flags: ignoreversion
Source: {#PayloadDir}\NOXIS.Quick.exe; DestDir: {app}; Flags: ignoreversion
Source: {#PayloadDir}\NOXIS.ico; DestDir: {app}; Flags: ignoreversion
Source: {#PayloadDir}\NOXIS.File.ico; DestDir: {app}; Flags: ignoreversion
Source: {#PayloadDir}\NOXIS.Container.ico; DestDir: {app}; Flags: ignoreversion
Source: {#PayloadDir}\Microsoft.Web.WebView2.Core.dll; DestDir: {app}; Flags: ignoreversion
Source: {#PayloadDir}\Microsoft.Web.WebView2.WinForms.dll; DestDir: {app}; Flags: ignoreversion
Source: {#PayloadDir}\WebView2Loader.dll; DestDir: {app}; Flags: ignoreversion
Source: {#PayloadDir}\WebView2.LICENSE.txt; DestDir: {app}; Flags: ignoreversion
Source: {#PayloadDir}\NOXIS.exe.sha256; DestDir: {app}; Flags: ignoreversion
Source: {#HelperFile}; DestDir: {app}; DestName: NOXIS.SetupHelper.exe; Flags: ignoreversion
Source: {#HelperFile}; DestName: NOXIS.SetupHelper.exe; Flags: dontcopy
Source: {#WebViewBootstrapper}; DestName: MicrosoftEdgeWebview2Setup.exe; Flags: dontcopy
Source: {#ArtDir}\payload-hashes.txt; Flags: dontcopy

[InstallDelete]
Type: files; Name: {app}\Uninstall.ps1

[Icons]
Name: {userdesktop}\NOXIS; Filename: {app}\NOXIS.exe; IconFilename: {app}\NOXIS.ico; Tasks: desktopicon; Check: RealInstallation
Name: {userprograms}\NOXIS; Filename: {app}\NOXIS.exe; IconFilename: {app}\NOXIS.ico; Tasks: startmenu; Check: RealInstallation

[Registry]
Root: HKCU; Subkey: Software\Microsoft\Windows\CurrentVersion\App Paths\NOXIS.exe; ValueType: string; ValueData: {app}\NOXIS.exe; Flags: uninsdeletekey; Check: RealInstallation
Root: HKCU; Subkey: Software\Microsoft\Windows\CurrentVersion\App Paths\NOXIS.exe; ValueType: string; ValueName: Path; ValueData: {app}; Check: RealInstallation

[Run]
Filename: {app}\NOXIS.Quick.exe; Parameters: --resident --warmup; Tasks: background; Flags: nowait runhidden; Check: RealInstallation
Filename: {app}\NOXIS.Quick.exe; Parameters: --app; Description: Открыть NOXIS; Flags: postinstall nowait skipifsilent; Check: RealInstallation

[Code]
var
  ModePage: TInputOptionWizardPage;
  AccessPage, KeyPage, TelegramPage, ImportPinPage, ConfigPinPage: TInputQueryWizardPage;
  ImportPage: TInputFileWizardPage;
  ProgressPage: TOutputMarqueeProgressWizardPage;
  WorkDir, DataRoot, PreviewPage, PreviewFile: String;
  ExistingConfig, Isolated, Prepared: Boolean;
  Footer: TNewStaticText;
  TelegramHelp, KeyHelp: TNewStaticText;
  TelegramHelpButton: TNewButton;
  PreviewTimer: UINT_PTR;

function PrintWindow(Wnd: HWND; DC: HDC; Flags: UINT): BOOL;
  external 'PrintWindow@user32.dll stdcall';
function SetTimer(Wnd: HWND; Id: UINT_PTR; Elapse: UINT; Callback: NativeInt): UINT_PTR;
  external 'SetTimer@user32.dll stdcall';
function KillTimer(Wnd: HWND; Id: UINT_PTR): BOOL;
  external 'KillTimer@user32.dll stdcall';
function UpdateWindow(Wnd: HWND): BOOL;
  external 'UpdateWindow@user32.dll stdcall';

function InstallerId(Param: String): String;
begin
  if ExpandConstant('{param:NOXISTEST|0}')='1' then Result := 'NOXIS.Installer.IsolatedTest'
  else Result := 'NOXIS';
end;

function RealInstallation: Boolean;
begin
  Result := not Isolated;
end;

function Quote(Value: String): String;
begin
  Result := '"' + Value + '"';
end;

function Json(Value: String): String;
var I: Integer;
begin
  Result := '"';
  for I := 1 to Length(Value) do
    case Value[I] of
      '"': Result := Result + '\"';
      '\': Result := Result + '\\'; #8: Result := Result + '\b'; #9: Result := Result + '\t'; #10: Result := Result + '\n'; #13: Result := Result + '\r';
    else
      Result := Result + Value[I];
    end;
  Result := Result + '"';
end;

function BoolJson(Value: Boolean): String;
begin
  if Value then Result := 'true' else Result := 'false';
end;

function Helper(Action, Extra: String): Boolean;
var RC: Integer; Params: String;
begin
  DeleteFile(WorkDir + '\result.json');
  Params := Action + ' --workspace ' + Quote(WorkDir) + ' ' + Extra;
  if Isolated then Params := Params + ' --isolated';
  Result := Exec(ExpandConstant('{tmp}\NOXIS.SetupHelper.exe'), Params,
    ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, RC) and (RC=0);
end;

function HelperError: String;
var Raw: AnsiString; S: String; BeginAt, EndAt: Integer;
begin
  Result := 'Не удалось завершить операцию. Проверьте файл, PIN и доступ к папкам.';
  if LoadStringFromFile(WorkDir+'\result.json',Raw) then begin
    S := UTF8Decode(Raw);
    BeginAt := Pos('"error": "',S);
    if BeginAt > 0 then begin
      S := Copy(S,BeginAt+10,Length(S));
      EndAt := Pos('"',S);
      if EndAt > 0 then Result := Copy(S,1,EndAt-1);
    end;
  end;
end;

function ModeName: String;
begin
  case ModePage.SelectedValueIndex of
    1: Result := 'new';
    2: Result := 'config';
    3: Result := 'full';
  else Result := 'keep';
  end;
end;

function IsHex(Value: String; Count: Integer): Boolean;
var I: Integer;
begin
  Result := Length(Value)=Count;
  if Result then for I := 1 to Length(Value) do
    if Pos(LowerCase(Value[I]),'0123456789abcdef')=0 then Result := False;
end;

function ShowProblem(Message: String): Boolean;
begin
  MsgBox(Message,mbError,MB_OK);
  Result := False;
end;

function PrepareProfile: Boolean;
var Request, ImportPin: String;
begin
  if ModeName='config' then ImportPin := ConfigPinPage.Values[0]
  else ImportPin := ImportPinPage.Values[0];
  Request := '{"mode":'+Json(ModeName)+',"data_root":'+Json(DataRoot)+
    ',"background":'+BoolJson(WizardIsTaskSelected('background'))+
    ',"source":'+Json(ImportPage.Values[0])+',"pin":'+Json(ImportPin)+
    ',"settings":{"lan_pin":'+Json(Trim(AccessPage.Values[0]))+
    ',"encryption_key":'+Json(Trim(KeyPage.Values[0]))+
    ',"noxis_bridge_bot_username":'+Json(Trim(KeyPage.Values[1]))+
    ',"api_id":'+Json(Trim(TelegramPage.Values[0]))+
    ',"api_hash":'+Json(Trim(TelegramPage.Values[1]))+
    ',"traffic_profile":"balanced","noxis_guide_complete":false}}';
  if not SaveStringToFile(WorkDir+'\request.json',UTF8Encode(Request),False) then begin
    Result := ShowProblem('Не удалось сохранить параметры установки.');
    Exit;
  end;
  Request := '';
  ProgressPage.SetText('Проверяем настройки и целостность данных','Действующие данные пока не изменяются. Для большого архива проверка может занять несколько минут.');
  ProgressPage.Show;
  try
    Result := Helper('prepare','');
  finally
    ProgressPage.Hide;
    DeleteFile(WorkDir+'\request.json');
  end;
  if not Result then Result := ShowProblem(HelperError);
  Prepared := Result;
end;

procedure OpenTelegramHelp(Sender: TObject);
var ErrorCode: Integer;
begin
  if not ShellExec('open','https://my.telegram.org/auth','','',SW_SHOWNORMAL,ewNoWait,ErrorCode) then
    MsgBox('Откройте https://my.telegram.org/auth в браузере и выберите API development tools.',mbInformation,MB_OK);
end;

procedure InitializeWizard;
var Raw: AnsiString;
begin
  Isolated := ExpandConstant('{param:NOXISTEST|0}')='1';
  PreviewPage := ExpandConstant('{param:NOXISPREVIEW|}');
  PreviewFile := ExpandConstant('{param:NOXISPREVIEWFILE|}');
  if PreviewFile<>'' then begin
    WizardForm.CenterOnShow := False;
    if GetEnv('NOXIS_SETUP_QA_DESKTOP')='1' then begin
      WizardForm.Left := 100;
      WizardForm.Top := 100;
    end else begin
      WizardForm.Left := -20000;
      WizardForm.Top := -20000;
    end;
  end;
  DataRoot := GetEnv('TGEXPORT_DATA_ROOT');
  if DataRoot='' then DataRoot := ExpandConstant('{userappdata}\Noxis');
  if Isolated and (CompareText(DataRoot,ExpandConstant('{userappdata}\Noxis'))=0) then
    RaiseException('Для изолированной проверки нужна отдельная папка данных.');
  WorkDir := ExpandConstant('{tmp}\noxis-profile');
  ExtractTemporaryFile('NOXIS.SetupHelper.exe');
  if not Helper('init','') then RaiseException('Не удалось создать закрытую папку установщика.');
  ExistingConfig := FileExists(DataRoot+'\config.yaml');
  ModePage := CreateInputOptionPage(wpSelectTasks,'Ваше пространство NOXIS',
    'Настройка здесь, до первого запуска','Выберите удобный способ. Импорт сначала проверяется и только затем применяется.',True,False);
  if ExistingConfig then ModePage.Add('Сохранить текущие настройки, ключи и сессии')
  else ModePage.Add('Настроить позже, при первом запуске NOXIS');
  ModePage.Add('Настроить NOXIS с нуля в установщике');
  ModePage.Add('Импортировать только настройки · YAML / JSON');
  ModePage.Add('Перенести настройки и данные · .noxispack');
  if ExistingConfig then ModePage.SelectedValueIndex := 0 else ModePage.SelectedValueIndex := 1;
  AccessPage := CreateInputQueryPage(ModePage.ID,'Локальный доступ',
    'Создайте PIN или пароль для входа','Минимум 4 символа. Он защищает вход в приложение и не передаётся серверу.');
  AccessPage.Add('PIN / пароль:',True);
  AccessPage.Add('Повторите PIN / пароль:',True);
  KeyPage := CreateInputQueryPage(AccessPage.ID,'Шифрование и сервер',
    'Один ключ для инструментов NOXIS','Оставьте ключ пустым — NOXIS создаст случайный 256-битный ключ. Для существующих файлов можно указать свой.');
  KeyPage.Add('Ключ шифрования · необязательно, 64 hex-символа:',True);
  KeyPage.Add('Telegram-бот NOXIS для Messenger, Cloud и обновлений:',False);
  KeyPage.Values[1] := '@noxismainserver_bot';
  TelegramPage := CreateInputQueryPage(KeyPage.ID,'Подключение Telegram',
    'Необязательный шаг','Заполните оба поля либо оставьте их пустыми. Вход в аккаунт Telegram выполняется отдельно в приложении.');
  TelegramPage.Add('API ID:',False);
  TelegramPage.Add('API hash · 32 hex-символа:',True);
  TelegramHelp := TNewStaticText.Create(WizardForm);
  TelegramHelp.Parent := TelegramPage.Surface;
  TelegramHelp.Top := TelegramPage.Edits[1].Top+TelegramPage.Edits[1].Height+ScaleY(12);
  TelegramHelp.Width := TelegramPage.SurfaceWidth;
  TelegramHelp.Height := ScaleY(92);
  TelegramHelp.AutoSize := False;
  TelegramHelp.WordWrap := True;
  TelegramHelp.Caption := '1. Войдите на my.telegram.org со своим номером.'+#13#10+
    '2. Откройте API development tools и создайте приложение либо откройте существующее.'+#13#10+
    '3. App api_id → API ID, App api_hash → API hash.'+#13#10+
    'Это не токен бота и не одноразовый код входа.';
  TelegramHelpButton := TNewButton.Create(WizardForm);
  TelegramHelpButton.Parent := TelegramPage.Surface;
  TelegramHelpButton.Top := TelegramHelp.Top+TelegramHelp.Height+ScaleY(8);
  TelegramHelpButton.Width := TelegramPage.SurfaceWidth;
  TelegramHelpButton.Height := ScaleY(28);
  TelegramHelpButton.Caption := 'Открыть официальный сайт Telegram';
  TelegramHelpButton.OnClick := @OpenTelegramHelp;
  KeyHelp := TNewStaticText.Create(WizardForm);
  KeyHelp.Parent := KeyPage.Surface;
  KeyHelp.Top := KeyPage.Edits[1].Top+KeyPage.Edits[1].Height+ScaleY(12);
  KeyHelp.Width := KeyPage.SurfaceWidth;
  KeyHelp.Height := ScaleY(60);
  KeyHelp.AutoSize := False;
  KeyHelp.WordWrap := True;
  KeyHelp.Caption := 'Личный ключ NOXIS создаёт автоматически; его не получают в Telegram.'+#13#10+
    'Имя бота @… выдаёт администратор NOXIS Server. Токен бота в это поле не вводится.';
  ImportPage := CreateInputFilePage(TelegramPage.ID,'Выберите файл для импорта',
    'Оригинал останется без изменений','Перед применением установщик проверит файл и сохранит заменяемые данные в резервную копию.');
  ImportPage.Add('Файл настроек или архив переноса:',
    'Настройки NOXIS (*.yaml;*.yml;*.json)|*.yaml;*.yml;*.json|Полный перенос NOXIS (*.noxispack)|*.noxispack|Все файлы|*.*','');
  ImportPinPage := CreateInputQueryPage(ImportPage.ID,'Доступ после переноса',
    'PIN зашифрованного архива .noxispack','Введите PIN переноса: 6 латинских букв или цифр. После переноса вход выполняется с PIN прежнего профиля NOXIS.');
  ImportPinPage.Add('PIN переноса · 6 символов:',True);
  ConfigPinPage := CreateInputQueryPage(ImportPinPage.ID,'Доступ к приложению',
    'Сохранить PIN из файла или задать новый','Оставьте оба поля пустыми, чтобы использовать PIN из настроек. Если в файле PIN отсутствует, задайте новый (минимум 4 символа).');
  ConfigPinPage.Add('Новый PIN для входа · необязательно:',True);
  ConfigPinPage.Add('Повторите новый PIN:',True);
  ProgressPage := CreateOutputMarqueeProgressPage('Подготовка профиля','Проверяем выбранные параметры');
  Footer := TNewStaticText.Create(WizardForm);
  Footer.Parent := WizardForm;
  Footer.SetBounds(ScaleX(24),WizardForm.NextButton.Top+ScaleY(7),
    WizardForm.BackButton.Left-ScaleX(42),ScaleY(22));
  Footer.Caption := 'NOXIS  0.11.5  /  20261224.1';
  Footer.Font.Size := 9;
  Footer.Enabled := False;
  WizardForm.FinishedLabel.AutoSize := True;
  if Helper('status','--data-root '+Quote(DataRoot)) and LoadStringFromFile(WorkDir+'\result.json',Raw) then
    if Pos('"background": false',UTF8Decode(Raw))>0 then
      WizardSelectTasks('desktopicon,startmenu,integration');
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if (PageID=AccessPage.ID) or (PageID=KeyPage.ID) or (PageID=TelegramPage.ID) then
    Result := ModeName<>'new';
  if PageID=ImportPage.ID then
    Result := (ModeName<>'config') and (ModeName<>'full');
  if PageID=ImportPinPage.ID then Result := ModeName<>'full';
  if PageID=ConfigPinPage.ID then Result := ModeName<>'config';
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var Id: Integer; Key: String;
begin
  Result := True;
  if Isolated and (ExpandConstant('{param:NOXISTESTREQUEST|}')<>'') then Exit;
  if CurPageID<>wpReady then Prepared := False;
  if (CurPageID=ModePage.ID) and ExistingConfig and (ModeName='new') then begin
    Result := ShowProblem('На этом устройстве уже есть профиль NOXIS. Сохраните его либо выберите импорт. Повторный мастер настройки доступен в самом приложении.');
    Exit;
  end;
  if CurPageID=AccessPage.ID then begin
    if Length(Trim(AccessPage.Values[0]))<4 then Result := ShowProblem('PIN должен содержать минимум 4 символа.')
    else if Trim(AccessPage.Values[0])<>Trim(AccessPage.Values[1]) then Result := ShowProblem('PIN и повтор не совпадают.');
  end;
  if CurPageID=KeyPage.ID then begin
    Key := Trim(KeyPage.Values[0]);
    if (Key<>'') and not IsHex(Key,64) then Result := ShowProblem('Ключ должен содержать 64 hex-символа. Оставьте поле пустым для автоматического создания.');
  end;
  if CurPageID=TelegramPage.ID then begin
    Key := Trim(TelegramPage.Values[1]);
    Id := StrToIntDef(Trim(TelegramPage.Values[0]),0);
    if ((Key<>'') or (Trim(TelegramPage.Values[0])<>'')) and ((Id<=0) or not IsHex(Key,32)) then
      Result := ShowProblem('Заполните API ID и API hash вместе либо оставьте оба поля пустыми.');
    if Result then Result := PrepareProfile;
  end;
  if CurPageID=ImportPage.ID then begin
    if not FileExists(ImportPage.Values[0]) then Result := ShowProblem('Выберите существующий файл настроек или .noxispack.');
  end;
  if CurPageID=ImportPinPage.ID then begin
    Result := PrepareProfile;
  end;
  if CurPageID=ConfigPinPage.ID then begin
    if ConfigPinPage.Values[0]<>ConfigPinPage.Values[1] then Result := ShowProblem('Новый PIN и повтор не совпадают.')
    else if (ConfigPinPage.Values[0]<>'') and (Length(Trim(ConfigPinPage.Values[0]))<4) then
      Result := ShowProblem('PIN должен содержать минимум 4 символа.');
    if Result then Result := PrepareProfile;
  end;
end;

function UpdateReadyMemo(Space,NewLine,MemoUserInfoInfo,MemoDirInfoInfo,MemoTypeInfoInfo,MemoComponentsInfoInfo,MemoGroupInfoInfo,MemoTasksInfoInfo: String): String;
var Choice: String;
begin
  case ModeName of
    'new': Choice := 'Первоначальная настройка · ключ и локальный доступ';
    'config': Choice := 'Импорт файла настроек · без переноса сессий и баз';
    'full': Choice := 'Полный перенос · настройки, ключи, сессии и базы';
  else if ExistingConfig then Choice := 'Сохранить текущие настройки и данные'
       else Choice := 'Настроить при первом запуске';
  end;
  Result := 'NOXIS {#AppVersion} · сборка {#BuildId}'+NewLine+NewLine+
    MemoDirInfoInfo+NewLine+NewLine+Choice+NewLine+NewLine+MemoTasksInfoInfo;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var RequestFile: String;
begin
  Result := '';
  if Isolated then begin
    RequestFile := ExpandConstant('{param:NOXISTESTREQUEST|}');
    if RequestFile<>'' then begin
      if not CopyFile(RequestFile,WorkDir+'\request.json',False) or not Helper('prepare','') then begin
        Result := HelperError;
        Exit;
      end;
      Prepared := True;
    end;
  end;
  if not Prepared and not PrepareProfile then begin
    Result := 'Исправьте параметры профиля и повторите установку.';
    Exit;
  end;
  if not Helper('stop','--install-root '+Quote(ExpandConstant('{app}'))) then
    Result := HelperError;
end;

procedure VerifyInstalledFiles;
var Lines: TArrayOfString; I,Split: Integer; Name,Expected: String;
begin
  ExtractTemporaryFile('payload-hashes.txt');
  if not LoadStringsFromFile(ExpandConstant('{tmp}\payload-hashes.txt'),Lines) then
    RaiseException('Не найден манифест установщика.');
  for I := 0 to GetArrayLength(Lines)-1 do begin
    Split := Pos('  ',Lines[I]);
    if Split>0 then begin
      Expected := Copy(Lines[I],1,Split-1);
      Name := Copy(Lines[I],Split+2,Length(Lines[I]));
      if CompareText(GetSHA256OfFile(ExpandConstant('{app}\')+Name),Expected)<>0 then
        RaiseException('Нарушена целостность файла '+Name+'. Повторите установку.');
    end;
  end;
end;

function WebViewAvailable: Boolean;
var Version,Key: String;
begin
  Key := 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  Result := ((RegQueryStringValue(HKCU,Key,'pv',Version) or
    RegQueryStringValue(HKLM32,Key,'pv',Version) or RegQueryStringValue(HKLM64,Key,'pv',Version)) and (Version<>'') and (Version<>'0.0.0.0'));
end;

procedure CurStepChanged(CurStep: TSetupStep);
var RC: Integer; Params,Meta: String;
begin
  if CurStep=ssPostInstall then begin
    WizardForm.StatusLabel.Caption := 'Проверяем файлы приложения…';
    VerifyInstalledFiles;
    if not Isolated and not WebViewAvailable then begin
      WizardForm.StatusLabel.Caption := 'Устанавливаем компонент интерфейса WebView2. Требуется интернет…';
      ExtractTemporaryFile('MicrosoftEdgeWebview2Setup.exe');
      if not Exec(ExpandConstant('{tmp}\MicrosoftEdgeWebview2Setup.exe'),'/silent /install','',SW_HIDE,ewWaitUntilTerminated,RC) or ((RC<>0) and (RC<>3010)) then
        RaiseException('Не удалось установить WebView2. Проверьте доступ к интернету и повторите установку NOXIS.');
    end;
    WizardForm.StatusLabel.Caption := 'Применяем проверенные настройки…';
    if not Helper('commit','--install-root '+Quote(ExpandConstant('{app}'))) then RaiseException(HelperError);
    if not Isolated then begin
      if WizardIsTaskSelected('integration') then Params := '--integration install'
      else Params := '--integration uninstall';
      if not Exec(ExpandConstant('{app}\NOXIS.exe'),Params,ExpandConstant('{app}'),SW_HIDE,ewWaitUntilTerminated,RC) or (RC<>0) then
        RaiseException('Не удалось зарегистрировать команды NOXIS в Windows. Повторите установку.');
    end;
    Meta := '{"version":"{#AppVersion}","build":"{#BuildId}","installer":"inno-single-exe","isolated":'+BoolJson(Isolated)+'}';
    SaveStringToFile(ExpandConstant('{app}\installation.json'),Meta,False);
  end;
end;

procedure CapturePreview(Wnd: HWND; Msg: UINT; Event: UINT_PTR; Time: DWORD);
var Bitmap: TBitmap;
begin
  if not WizardForm.Visible then Exit;
  KillTimer(0,PreviewTimer);
  PreviewTimer := 0;
  if PreviewPage<>'' then begin
    if PreviewPage<>'welcome' then begin
      WizardForm.OuterNotebook.ActivePage := WizardForm.InnerPage;
      if PreviewPage='options' then WizardForm.InnerNotebook.ActivePage := ModePage.Surface;
      if PreviewPage='pin' then WizardForm.InnerNotebook.ActivePage := AccessPage.Surface;
      if PreviewPage='telegram' then WizardForm.InnerNotebook.ActivePage := TelegramPage.Surface;
      if PreviewPage='key' then WizardForm.InnerNotebook.ActivePage := KeyPage.Surface;
      if PreviewPage='import' then WizardForm.InnerNotebook.ActivePage := ImportPage.Surface;
      WizardForm.PageNameLabel.Caption := 'Ваше пространство NOXIS';
      WizardForm.PageDescriptionLabel.Caption := 'Установка и первоначальная настройка';
    end;
    if GetEnv('NOXIS_SETUP_QA_EXTERNAL')='1' then begin
      SaveStringToFile(PreviewFile+'.hwnd',IntToStr(WizardForm.Handle),False);
      Exit;
    end;
    UpdateWindow(WizardForm.Handle);
    WizardForm.Refresh;
    Bitmap := TBitmap.Create;
    try
      Bitmap.Width := WizardForm.Width;
      Bitmap.Height := WizardForm.Height;
      PrintWindow(WizardForm.Handle,Bitmap.Canvas.Handle,2);
      Bitmap.SaveToFile(PreviewFile);
    finally Bitmap.Free; end;
    PreviewPage := '';
    PostMessage(WizardForm.Handle,$0010,0,0);
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (PreviewPage<>'') and (CurPageID=wpWelcome) and (PreviewTimer=0) then
    PreviewTimer := SetTimer(0,0,750,CreateCallback(@CapturePreview));
end;

procedure CancelButtonClick(CurPageID: Integer; var Cancel,Confirm: Boolean);
begin
  if PreviewFile<>'' then Confirm := False;
end;

procedure DeinitializeSetup;
begin
  if PreviewTimer<>0 then KillTimer(0,PreviewTimer);
  if WorkDir<>'' then DelTree(WorkDir,True,True,True);
end;

function InitializeUninstall: Boolean;
var Raw: AnsiString; RC: Integer; Extra: String;
begin
  Isolated := False;
  if LoadStringFromFile(ExpandConstant('{app}\installation.json'),Raw) then
    Isolated := Pos('"isolated":true',String(Raw))>0;
  Extra := 'unregister --workspace '+Quote(ExpandConstant('{tmp}\noxis-uninstall'))+
    ' --install-root '+Quote(ExpandConstant('{app}'));
  if Isolated then Extra := Extra+' --isolated';
  Result := Exec(ExpandConstant('{app}\NOXIS.SetupHelper.exe'),Extra,'',SW_HIDE,ewWaitUntilTerminated,RC) and (RC=0);
  if not Result then MsgBox('Не удалось завершить NOXIS. Закройте приложение и повторите удаление.',mbError,MB_OK);
end;

[UninstallDelete]
Type: files; Name: {app}\installation.json
