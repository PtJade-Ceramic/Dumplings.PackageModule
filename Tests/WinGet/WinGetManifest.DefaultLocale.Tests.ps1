. (Join-Path $PSScriptRoot '..\Support\TestBootstrap.ps1')

BeforeDiscovery {
  . (Resolve-DumplingsTestModulePath 'Tests\Support\Import-DataInfrastructure.ps1')
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\Data\YamlSchema.psm1') -Force
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\WinGet\WinGetManifestSchema.psm1') -Force
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\WinGet\WinGetManifestModel.psm1') -Force
}

BeforeAll {
  function New-TestManifestSet {
    param ([string]$DefaultLocale = 'en-US')
    $Localizations = @(
      [ordered]@{ PackageLocale = 'zh-CN'; Publisher = 'Contoso 中国'; PackageName = 'Contoso 应用'; License = 'MIT'; ShortDescription = '中文简介' }
      [ordered]@{ PackageLocale = 'de-DE'; Publisher = 'Contoso GmbH'; PackageName = 'Contoso App'; License = 'MIT'; ShortDescription = 'Deutsche Kurzbeschreibung' }
    )
    $Default = [ordered]@{ PackageLocale = $DefaultLocale; Publisher = 'Contoso'; PackageName = 'Contoso App'; License = 'MIT'; ShortDescription = 'English summary' }
    if ($DefaultLocale -ceq 'zh-CN') {
      $Default = $Localizations[0]
      $Localizations = @(
        [ordered]@{ PackageLocale = 'en-US'; Publisher = 'Contoso'; PackageName = 'Contoso App'; License = 'MIT'; ShortDescription = 'English summary' }
        $Localizations[1]
      )
    }
    New-WinGetManifestModel -PackageIdentifier 'Contoso.App' -PackageVersion '1.2.3' -Moniker 'contoso' -ManifestVersion '1.28.0' `
      -InstallerDefaults ([ordered]@{}) -Installers ([System.Collections.IDictionary[]]@([ordered]@{ Architecture = 'x64'; InstallerUrl = 'https://example.test/setup.exe'; InstallerSha256 = 'A' * 64 })) `
      -DefaultLocalization $Default -Localizations $Localizations -SourceFormat Memory
  }

  function Get-LocaleOrder {
    param ($Manifest)
    @([string]$Manifest.DefaultLocalization['PackageLocale']) + @($Manifest.Localizations | ForEach-Object { [string]$_['PackageLocale'] })
  }
}

Describe 'Set-WinGetManifestDefaultLocale' -Tag Unit {
  It 'promotes the declared localization and demotes the authored default' {
    $Manifest = New-TestManifestSet
    $Result = Set-WinGetManifestDefaultLocale -Manifest $Manifest -Locale 'zh-CN'

    $Result.DefaultLocalization['PackageLocale'] | Should -BeExactly 'zh-CN'
    $Result.DefaultLocalization['ShortDescription'] | Should -BeExactly '中文简介'
    (Get-LocaleOrder $Result) | Should -Be @('zh-CN', 'en-US', 'de-DE')
    @($Result.Localizations).Count | Should -Be 2
  }

  It 'keeps the fields of the demoted default' {
    $Manifest = New-TestManifestSet
    $Result = Set-WinGetManifestDefaultLocale -Manifest $Manifest -Locale 'zh-CN'

    $Demoted = @($Result.Localizations | Where-Object { [string]$_['PackageLocale'] -ceq 'en-US' })[0]
    $Demoted['Publisher'] | Should -BeExactly 'Contoso'
    $Demoted['ShortDescription'] | Should -BeExactly 'English summary'
  }

  It 'keeps the moniker of the set at the model level' {
    $Manifest = New-TestManifestSet
    $Result = Set-WinGetManifestDefaultLocale -Manifest $Manifest -Locale 'zh-CN'

    $Result.Moniker | Should -BeExactly 'contoso'
    $Result.DefaultLocalization.Contains('Moniker') | Should -BeFalse
  }

  It 'keeps the installer document of the set' {
    $Manifest = New-TestManifestSet
    $Result = Set-WinGetManifestDefaultLocale -Manifest $Manifest -Locale 'zh-CN'

    @($Result.Installers).Count | Should -Be 1
    $Result.Installers[0]['InstallerUrl'] | Should -BeExactly 'https://example.test/setup.exe'
  }

  It 'leaves a set that already declares the localization as its default alone' {
    $Manifest = New-TestManifestSet -DefaultLocale 'zh-CN'
    $Result = Set-WinGetManifestDefaultLocale -Manifest $Manifest -Locale 'zh-CN'

    $Result | Should -Be $Manifest
  }

  It 'matches the stated localization regardless of its tag casing' {
    $Manifest = New-TestManifestSet
    $Result = Set-WinGetManifestDefaultLocale -Manifest $Manifest -Locale 'ZH-cn'

    $Result.DefaultLocalization['PackageLocale'] | Should -BeExactly 'zh-CN'
  }

  It 'fails when the set declares no such localization' {
    $Manifest = New-TestManifestSet
    { Set-WinGetManifestDefaultLocale -Manifest $Manifest -Locale 'ja-JP' } | Should -Throw '*declares no*j*JP*'
  }

  It 'does not modify the model it is given' {
    $Manifest = New-TestManifestSet
    $null = Set-WinGetManifestDefaultLocale -Manifest $Manifest -Locale 'zh-CN'

    $Manifest.DefaultLocalization['PackageLocale'] | Should -BeExactly 'en-US'
    (Get-LocaleOrder $Manifest) | Should -Be @('en-US', 'zh-CN', 'de-DE')
  }
}
