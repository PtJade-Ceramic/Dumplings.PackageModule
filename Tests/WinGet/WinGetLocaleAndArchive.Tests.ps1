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
  It 'reports the capture the archive answered with instead of the requested date' {
    $Response = [pscustomobject]@{
      Content      = '<html lang="zh-CN"></html>'
      BaseResponse = [pscustomobject]@{
        RequestMessage = [pscustomobject]@{ RequestUri = [uri]'https://web.archive.org/web/20210826050131id_/https://www.feishu.cn/' }
      }
    }
    Mock Invoke-WebRequest -ModuleName Web { $Response }

    $Page = Get-WinGetArchivedPage -Uri 'https://www.feishu.cn/' -Date ([datetime]'2021-08-25')

    $Page.Content | Should -BeLike '*lang="zh-CN"*'
    $Page.Capture | Should -BeExactly '20210826050131'
    Should -Invoke Invoke-WebRequest -ModuleName Web -Times 1 -ParameterFilter { $Uri -eq 'https://web.archive.org/web/20210825id_/https://www.feishu.cn/' }
  }

  It 'retries a failed attempt and raises the failure at the last one' {
    $Global:ArchiveAttempts = 0
    Mock Invoke-WebRequest -ModuleName Web { $Global:ArchiveAttempts++; throw 'archive unavailable' }

    { Get-WinGetArchivedPage -Uri 'https://www.feishu.cn/' -Date ([datetime]'2021-08-25') -MaximumAttempts 2 } | Should -Throw '*archive unavailable*'
    $Global:ArchiveAttempts | Should -Be 2
  }
}
