. (Join-Path $PSScriptRoot '..\Support\TestBootstrap.ps1')

BeforeDiscovery {
  . (Resolve-DumplingsTestModulePath 'Tests\Support\Import-DataInfrastructure.ps1')
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\Data\YamlSchema.psm1') -Force
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\WinGet\WinGetManifestSchema.psm1') -Force
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\WinGet\WinGetManifestModel.psm1') -Force
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\Networking\Web.psm1') -Force
}

Describe 'Resolve-WinGetLocaleTag' -Tag Unit {
  It 'returns the declared tag when the language matches it exactly' {
    Resolve-WinGetLocaleTag -Language 'zh-CN' -DeclaredTag @('en-US', 'zh-CN') | Should -BeExactly 'zh-CN'
  }

  It 'matches the declared tag regardless of casing' {
    Resolve-WinGetLocaleTag -Language 'ZH-cn' -DeclaredTag @('en-US', 'zh-CN') | Should -BeExactly 'zh-CN'
  }

  It 'names a declared tag when the language shares its primary subtag' {
    Resolve-WinGetLocaleTag -Language 'zh' -DeclaredTag @('en-US', 'zh-CN') | Should -BeExactly 'zh-CN'
    Resolve-WinGetLocaleTag -Language 'zh-Hans-CN' -DeclaredTag @('en-US', 'zh-CN') | Should -BeExactly 'zh-CN'
  }

  It 'names no tag when several declared tags share the primary subtag' {
    Resolve-WinGetLocaleTag -Language 'en' -DeclaredTag @('en-US', 'en-GB') | Should -BeNullOrEmpty
  }

  It 'names no tag when nothing is declared for the language' {
    Resolve-WinGetLocaleTag -Language 'ja-JP' -DeclaredTag @('en-US', 'zh-CN') | Should -BeNullOrEmpty
    Resolve-WinGetLocaleTag -Language '' -DeclaredTag @('en-US') | Should -BeNullOrEmpty
  }
}

Describe 'Get-WinGetArchivedPage' -Tag Unit {
  BeforeAll {
    # The reader asks the archive at one endpoint, so the tests answer for it on the loopback address
    # instead of reaching the service: the redirect, the body beside it, and the refusal are answers
    # a server gives, and every request is recorded so a test can state which addresses were asked.
    $ArchiveRequests = [System.Collections.Generic.List[string]]::new()
    $ArchiveListener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $ArchiveListener.Start()
    $ArchivePort = ([System.Net.IPEndPoint]$ArchiveListener.LocalEndpoint).Port

    $ArchiveServer = @'
param($Listener, $Port, $Requests)

while ($true) {
  $Client = $Listener.AcceptTcpClient()
  $Stream = $Client.GetStream()
  $Request = [System.Text.StringBuilder]::new()
  $Buffer = [byte[]]::new(4096)
  while ($true) {
    $Read = $Stream.Read($Buffer, 0, $Buffer.Length)
    if ($Read -le 0) { break }
    [void]$Request.Append([System.Text.Encoding]::ASCII.GetString($Buffer, 0, $Read))
    if ($Request.ToString().Contains("`r`n`r`n")) { break }
  }

  $Path = ($Request.ToString() -split "`r`n")[0].Split(' ')[1]
  $Requests.Add($Path)
  $Status = '200 OK'
  $Headers = @('Content-Type: text/html; charset=utf-8')
  $Body = [byte[]]@()
  $Refused = $false
  switch -Wildcard ($Path) {
    '/stop' { $Client.Close(); return }
    '/web/20210825id_/https://www.feishu.cn/' {
      $Status = '302 Found'
      $Headers += "Location: http://127.0.0.1:$Port/web/20210826050131id_/https://www.feishu.cn/"
      $Headers += 'x-archive-redirect-reason: found capture at 20210826050131'
    }
    '/web/20210826050131id_/https://www.feishu.cn/' { $Body = [System.Text.Encoding]::UTF8.GetBytes('<html lang="zh-CN"></html>') }
    '/web/20230424id_/https://www.feishu.cn/' {
      $Status = '302 Found'
      $Headers += 'Location: https://web.archive.org/web/20230424222052id_/https://www.larksuite.com/en_us/?from_site=feishu'
      $Body = [System.Text.Encoding]::UTF8.GetBytes('<a href="https://www.larksuite.com/en_us/?from_site=feishu">Found</a>.' + "`n`n" + '<html lang="zh"><body>飞书</body></html>')
    }
    '/web/20210824id_/https://www.feishu.cn/' { $Refused = $true }
    '/web/20240520id_/https://www.feishu.cn/' {
      $Status = '302 Found'
      $Headers += "Location: http://127.0.0.1:$Port/web/20240521052825id_/https://www.larksuite.com/en_us/?from_site=feishu"
    }
    '/web/20240105084012id_/https://www.feishu.cn/' { $Body = [System.Text.Encoding]::UTF8.GetBytes('<html lang="zh"><body>旧版页面</body></html>') }
    '/web/20240902070508id_/https://www.feishu.cn/' { $Body = [System.Text.Encoding]::UTF8.GetBytes('<html lang="zh"><body>新版页面</body></html>') }
    # A bundle states no document, and the crawl can store only part of it, so the file is read from
    # another capture of the same content-addressed address when one holds more of it.
    '/web/20260727id_/https://www.feishu.cn/static/js/vendor-components-B2CY36Kf.js' { $Body = [System.Text.Encoding]::UTF8.GetBytes('footerData={menus:[{label:"A",children:') }
    '/web/20260818063939id_/https://www.feishu.cn/static/js/vendor-components-B2CY36Kf.js' { $Body = [System.Text.Encoding]::UTF8.GetBytes('<html></html>' + ('x' * 40000)) }
    '/cdx/search/cdx*' {
      $Headers = @('Content-Type: application/json')
      if ($Path -like '*vendor-components*') {
        $Body = [System.Text.Encoding]::UTF8.GetBytes('[["timestamp","length"],["20260727","4816"],["20260818063939","1400000"]]')
      } else {
        # The index occasionally states a record size that is not a nonnegative number at all, and the
        # search has to step over it instead of ending.
        $Body = [System.Text.Encoding]::UTF8.GetBytes('[["timestamp","length"],["20240521052825","964"],["20240105084012","-4042655429"],["20240105084012","210000"],["20240902070508","230000"]]')
      }
    }
  }

  if ($Refused) {
    $Client.Close()
    continue
  }

  $Head = "HTTP/1.1 $Status`r`n" + (($Headers | ForEach-Object { "$_`r`n" }) -join '') + "Content-Length: $($Body.Length)`r`nConnection: close`r`n`r`n"
  $Bytes = [System.Text.Encoding]::ASCII.GetBytes($Head)
  $Stream.Write($Bytes, 0, $Bytes.Length)
  if ($Body.Length) { $Stream.Write($Body, 0, $Body.Length) }
  $Stream.Flush()
  $Client.Close()
}
'@

    $script:OriginalArchiveRoot = & (Get-Module Web) { $DumplingsWebArchiveRoot }
    & (Get-Module Web) { param($Root) $script:DumplingsWebArchiveRoot = $Root } "http://127.0.0.1:$ArchivePort"

    $ArchiveServerRunspace = [powershell]::Create()
    [void]$ArchiveServerRunspace.AddScript($ArchiveServer).AddArgument($ArchiveListener).AddArgument($ArchivePort).AddArgument($ArchiveRequests)
    $script:ArchiveServerHandle = $ArchiveServerRunspace.BeginInvoke()
  }

  AfterAll {
    & (Get-Module Web) { param($Root) $script:DumplingsWebArchiveRoot = $Root } $script:OriginalArchiveRoot
    try {
      $StopClient = [System.Net.Sockets.TcpClient]::new('127.0.0.1', $ArchivePort)
      $StopStream = $StopClient.GetStream()
      $StopBytes = [System.Text.Encoding]::ASCII.GetBytes("GET /stop HTTP/1.1`r`nHost: 127.0.0.1`r`n`r`n")
      $StopStream.Write($StopBytes, 0, $StopBytes.Length)
      $StopStream.Flush()
      $StopClient.Close()
      $null = $ArchiveServerRunspace.EndInvoke($script:ArchiveServerHandle)
    } catch {
      $ArchiveServerRunspace.Stop()
    }
    $ArchiveServerRunspace.Dispose()
    $ArchiveListener.Stop()
  }

  It 'reports the capture the archive answered with instead of the requested date' {
    $ArchiveRequests.Clear()

    $Page = Get-WinGetArchivedPage -Uri 'https://www.feishu.cn/' -Date ([datetime]'2021-08-25')

    $Page.Content | Should -BeExactly '<html lang="zh-CN"></html>'
    $Page.Capture | Should -BeExactly '20210826050131'
    $Page.Redirect | Should -BeNullOrEmpty
    $ArchiveRequests | Should -HaveCount 2
    $ArchiveRequests[0] | Should -BeExactly '/web/20210825id_/https://www.feishu.cn/'
  }

  It 'reads the page beside the redirect the crawl recorded instead of following it' {
    $ArchiveRequests.Clear()

    $Page = Get-WinGetArchivedPage -Uri 'https://www.feishu.cn/' -Date ([datetime]'2023-04-24')

    $Page.Content | Should -BeExactly '<html lang="zh"><body>飞书</body></html>'
    $Page.Capture | Should -BeExactly '20230424'
    $Page.Redirect | Should -BeExactly 'https://web.archive.org/web/20230424222052id_/https://www.larksuite.com/en_us/?from_site=feishu'
    $ArchiveRequests | Should -HaveCount 1
  }

  It 'reads the nearest capture that stored a page when the requested one stored none' {
    $ArchiveRequests.Clear()

    $Page = Get-WinGetArchivedPage -Uri 'https://www.feishu.cn/' -Date ([datetime]'2024-05-20') -FallbackDays 120

    $Page.Content | Should -BeExactly '<html lang="zh"><body>新版页面</body></html>'
    $Page.Capture | Should -BeExactly '20240902070508'
    $ArchiveRequests | Should -HaveCount 5
    $ArchiveRequests[0] | Should -BeLike '/web/20240520id_*'
    $ArchiveRequests[1] | Should -BeLike '/cdx/search/cdx*from=20240506&to=20240603*'
    $ArchiveRequests[4] | Should -BeLike '/web/20240902070508id_*'
  }

  It 'keeps the capture the date resolves to when it states a page' {
    $ArchiveRequests.Clear()

    $Page = Get-WinGetArchivedPage -Uri 'https://www.feishu.cn/' -Date ([datetime]'2021-08-25') -FallbackDays 120

    $Page.Capture | Should -BeExactly '20210826050131'
    @($ArchiveRequests | Where-Object { $_ -like '/cdx/*' }) | Should -BeNullOrEmpty
  }

  It 'states no page when no capture within the distance stored one' {    $ArchiveRequests.Clear()

    $Page = Get-WinGetArchivedPage -Uri 'https://www.feishu.cn/' -Date ([datetime]'2024-05-20') -FallbackDays 30

    $Page.Content | Should -BeNullOrEmpty
    $Page.Capture | Should -BeExactly '20240520'
  }

  It 'reads another capture of a file the requested capture stored only in part' {
    $ArchiveRequests.Clear()

    $Page = Get-WinGetArchivedPage -Uri 'https://www.feishu.cn/static/js/vendor-components-B2CY36Kf.js' -Date ([datetime]'2026-07-27') -FallbackDays 120 -MinimumContentLength 20000

    $Page.Capture | Should -BeExactly '20260818063939'
    $Page.Content.Length | Should -BeGreaterThan 20000
  }

  It 'retries a failed attempt and raises the failure at the last one' {
    Mock Start-Sleep -ModuleName Web { }

    { Get-WinGetArchivedPage -Uri 'https://www.feishu.cn/' -Date ([datetime]'2021-08-24') -MaximumAttempts 2 } | Should -Throw
    Should -Invoke Start-Sleep -ModuleName Web -Times 1

    { Get-WinGetArchivedPage -Uri 'https://www.feishu.cn/' -Date ([datetime]'2021-08-24') -MaximumAttempts 3 } | Should -Throw
    Should -Invoke Start-Sleep -ModuleName Web -Times 3
  }
}
