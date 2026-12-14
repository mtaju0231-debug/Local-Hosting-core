from setuptools import Extension, setup
from Cython.Build import cythonize


ext_modules = [
    Extension(
        name="cpp_bridge",
        sources=["cpp_bridge.pyx", "logic_core.cpp"],
        language="c++",
        extra_compile_args=["-O3", "-std=c++17"],
    )
]


setup(
    name="cpp_bridge",
    ext_modules=cythonize(ext_modules, compiler_directives={"language_level": "3"}),
)