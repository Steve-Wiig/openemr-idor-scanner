<?php
require_once("../../globals.php");

class ORDataObject
{
    public function persist() {}
}

class FormUrlEntity extends ORDataObject
{
    public $id;
    function __construct($id = null) { $this->id = $id; }
}

class C_FormUrlController extends Controller
{
    public $form;
    function default_action_process()
    {
        $this->form = new FormUrlEntity($_POST['id']);
        parent::populate_object($this->form);
        $this->form->persist();
    }
}

$base = "https://example.org"; $c = new C_FormUrlController(); echo $c->default_action_process();

