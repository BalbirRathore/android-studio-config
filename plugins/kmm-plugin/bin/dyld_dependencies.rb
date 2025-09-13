#!/usr/bin/env ruby

require 'open3'

FILTER_MACRO = lambda { |path| !path.start_with?("@") }
FILTER_USER = lambda do |path|
  # TODO: other dirs?
  # TODO: can user's libs end up here?
  [/^\/System\/Library/, /^\/usr\/lib/].any? { |regex| regex =~ path }
end

def filtered_out?(filters, path)
  filters.any? { |f| f.call(path) }
end

pre_filters = []
post_filters = []
$debug = false
binaries = []
ARGV.each do |arg|
  if arg == "-m" # print only libs linked via macro paths
    post_filters << FILTER_MACRO
  elsif arg == "-u" # traverse user libs only (do not process system libraries and their dependencies)
    pre_filters << FILTER_USER
  elsif arg == "-d" # include debug output
    $debug = true
  else
    binaries << arg
  end
end

def debug(msg)
  return unless $debug
  puts "!!: #{msg}"
end

# helper class for resolving macro paths
class ResolveContext
  attr_reader :parent, :loader_path, :rpaths

  def initialize(loader_file, parent = nil, rpaths = [])
    @parent = parent
    @loader_path = File.dirname(loader_file)
    parent_rpaths = (parent && parent.rpaths) || []
    @rpaths = (rpaths + parent_rpaths).uniq # see @rpath section of 'man dyld'
  end

  def exe_path
    (@parent && @parent.exe_path) || @loader_path
  end
end

def add_lib(ls, lib_name, lib_path)
  ls[lib_path] = lib_name
end

def print_libs(ls, filters)
  ls.each do |lib, path|
    puts "#{lib}" if lib && !filtered_out?(filters, path)
  end
end

def resolve_macro_path(path, ctx)
  if path.start_with?("@loader_path")
    return resolve_path(path.sub(/@loader_path/, ctx.loader_path), ctx)
  elsif path.start_with?("@executable_path")
    return resolve_path(path.sub(/@executable_path/, ctx.exe_path), ctx)
  elsif path.start_with?("@rpath")
    ctx.rpaths.each do |rp|
      l = resolve_path(path.sub(/@rpath/, rp), ctx)
      return l if File.exists?(l)
    end
  end

  nil
end

def macro_path?(path)
  path && path.start_with?("@")
end

def resolve_path(path, ctx)
  debug("path =>: #{path}")
  result =
      if macro_path?(path)
        resolve_macro_path(path, ctx)
      else
        path
      end

  debug("path <=: #{result}")
  result
end


LOAD_CMDS = %w(LC_LOAD_DYLIB LC_LOAD_WEAK_DYLIB LC_REEXPORT_DYLIB LC_LOAD_DYLINKER LC_LOADFVMLIB LC_LOAD_UPWARD_DYLIB)
RPATH_CMD = "LC_RPATH"

PATH_REGEX = /\s*path\s+([^\()]*)\s*\(/
NAME_REGEX = /\s*name\s+([^\()]*)\s*\(/
CMD_REGEX = /\s*cmd\s+(LC_.*)\b/

def find_param(params, param_regex)
  params.each do |p|
    return $1.strip if param_regex =~ p
  end
  nil
end

def handle_cmd(cmd, cmd_params, libs, rpaths)
  if LOAD_CMDS.include? cmd
    lib = find_param(cmd_params, NAME_REGEX)
    libs << lib if lib
    debug("CMD load: '#{cmd}', '#{lib}'") if lib
  elsif RPATH_CMD == cmd
    rpath = find_param(cmd_params, PATH_REGEX)
    rpaths << rpath if rpath
    debug("CMD rpath: '#{cmd}', '#{rpath}'") if rpath
  end
end

def otool(lib)
  libs = []
  rpaths = []
  Open3.popen3('otool', '-l', lib) do |_, stdout, _, _|
    cmd = nil
    cmd_params = []
    stdout.each_line do |line|
      CMD_REGEX =~ line
      new_cmd = $1
      if new_cmd
        handle_cmd(cmd, cmd_params, libs, rpaths)
        cmd = new_cmd
        cmd_params = []
      else
        cmd_params << line
      end
    end
  end

  return nil unless $? && $?.success?

  [libs, rpaths]
end

def has_lib_at_path(libs, path)
  libs[path]
end

def get_dependencies(lib_name, ctx, all_libs, unresolved, filters)
  return unless lib_name

  path = resolve_path(lib_name, ctx)
  # Relative paths are expanded against local file system.
  # This can produce invalid paths for remote iOS targets
  # but we don't care since in this case standard libraries are
  # linked with absolute paths and dynamic linking with
  # third-party libraries is forbidden anyway.
  path = File.expand_path(path) if path
  unless path
    add_lib(unresolved, lib_name, lib_name)
    return
  end

  return if has_lib_at_path(all_libs, path) # prevent multiple resolving of same lib dependencies
  return if filtered_out?(filters, path) # do not include or traverse libs we are not interested in

  debug("===>: #{path}")
  add_lib(all_libs, lib_name, path)

  libs, rpaths = otool(path)
  return unless libs
  child_ctx = ResolveContext.new(path, ctx, rpaths || [])
  libs.each do |p|
    get_dependencies(p, child_ctx, all_libs, unresolved, filters)
  end
  debug("<===: #{path}")
end


all = {}
unresolved = {}
binaries.each do |bin|
  get_dependencies(bin, ResolveContext.new(bin), all, unresolved, pre_filters)
end

print_libs(all, post_filters)
